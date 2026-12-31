//! Streaming framing for POST /cosign (§7.4). Stop at each durable decision
//! boundary, even when later data arrived in the same transport frame.

use actual_trash_keys::{
    Event, Identity,
    certificate::{Body, CosignResponse, MAX_BATCH_BYTES, Pins, Signature},
    tlog::{Hash, cover},
};
use axum::{
    body::{Body as HttpBody, Bytes},
    http::StatusCode,
};
use http_body_util::BodyExt;

type Result<T> = std::result::Result<T, StatusCode>;
const BAD: StatusCode = StatusCode::BAD_REQUEST;
const LARGE: StatusCode = StatusCode::PAYLOAD_TOO_LARGE;

pub(super) struct Header {
    pub(super) log: Identity,
    pub(super) base: u64,
    pub(super) signature: Box<Signature>,
    pub(super) catchup: bool,
    target: Vec<u8>,
    valid_flag: bool,
}

impl Header {
    /// Perform only after routing by the log fingerprint.
    pub(super) fn verify(&self, pins: &Pins<'_>) -> Result<Body> {
        if self.log != Identity::from(pins.log()) {
            return Err(StatusCode::NOT_FOUND);
        }
        let end = u64::from_be_bytes(self.target[64..72].try_into().unwrap());
        if !self.valid_flag || self.base > end {
            return Err(BAD);
        }
        let target = Body::parse(&self.target).map_err(|_| StatusCode::UNPROCESSABLE_ENTITY)?;
        target
            .verify_log(pins.log(), &self.signature)
            .map_err(|_| BAD)?;
        self.budget(&target, 0)?;
        Ok(target)
    }

    fn budget(&self, target: &Body, proof: usize) -> Result<()> {
        let header = 8 + self.target.len() + size_of::<Signature>() + 1;
        let bytes = MAX_BATCH_BYTES
            .checked_sub(header)
            .and_then(|b| b.checked_sub(proof))
            .ok_or(LARGE)?;
        let count = target.tree_size().checked_sub(self.base).ok_or(BAD)?;
        if count > (bytes / Event::SIZES[0]) as u64 {
            return Err(LARGE);
        }
        Ok(())
    }
}

pub(super) enum Tail {
    Renewal,
    Duplicate,
    Direct,
}

pub(super) struct Reader {
    body: HttpBody,
    chunk: Bytes,
    declared: Option<u64>,
    consumed: usize,
}

fn root_count(old: u64, base: u64) -> Result<usize> {
    Ok(cover(old, base).map_err(|_| BAD)?.count())
}

impl Reader {
    pub(super) fn new(body: HttpBody, declared: Option<u64>) -> Result<Self> {
        if declared.is_some_and(|len| len > MAX_BATCH_BYTES as u64) {
            return Err(LARGE);
        }
        Ok(Self {
            body,
            chunk: Bytes::new(),
            declared,
            consumed: 0,
        })
    }

    // Charge only bytes used by the selected path. A rejection after the
    // header or old field must not depend on how HTTP split the frames.
    async fn take(&mut self, limit: usize) -> Result<Option<Bytes>> {
        while self.chunk.is_empty() {
            let Some(frame) = self.body.frame().await else {
                if self.declared.is_some_and(|n| n != self.consumed as u64) {
                    return Err(BAD);
                }
                return Ok(None);
            };
            if let Ok(data) = frame.map_err(|_| BAD)?.into_data() {
                self.chunk = data;
            }
        }
        let len = self.chunk.len().min(limit);
        self.consumed = self.consumed.checked_add(len).ok_or(LARGE)?;
        if self.consumed > MAX_BATCH_BYTES {
            return Err(LARGE);
        }
        if self.declared.is_some_and(|n| n < self.consumed as u64) {
            return Err(BAD);
        }
        Ok(Some(self.chunk.split_to(len)))
    }

    async fn read(&mut self, mut len: usize, mut out: Option<&mut Vec<u8>>) -> Result<()> {
        while len > 0 {
            let chunk = self.take(len).await?.ok_or(BAD)?;
            if let Some(buf) = &mut out {
                buf.extend_from_slice(&chunk);
            }
            len -= chunk.len();
        }
        Ok(())
    }

    async fn number(&mut self) -> Result<u64> {
        let mut bytes = Vec::with_capacity(8);
        self.read(8, Some(&mut bytes)).await?;
        Ok(u64::from_be_bytes(bytes.try_into().unwrap()))
    }

    // Derive body length from N without interpreting any signed fields.
    // A redundant certificate requires framing alone.
    async fn framed(&mut self) -> Result<Vec<u8>> {
        let mut bytes = Vec::with_capacity(Body::MAX_SIZE);
        self.read(Body::PREFIX, Some(&mut bytes)).await?;
        let len = Body::framed_len(&bytes).map_err(|_| BAD)?;
        self.read(len - Body::PREFIX, Some(&mut bytes)).await?;
        Ok(bytes)
    }

    pub(super) async fn header(&mut self) -> Result<Header> {
        let base = self.number().await?;
        let target = self.framed().await?;
        let log = Identity::from_bytes(*target.first_chunk().unwrap());
        let mut signed = Vec::with_capacity(size_of::<Signature>() + 1);
        self.read(size_of::<Signature>() + 1, Some(&mut signed))
            .await?;
        let flag = signed.pop().unwrap();
        Ok(Header {
            log,
            base,
            target,
            signature: signed.into_boxed_slice().try_into().unwrap(),
            catchup: flag == 1,
            valid_flag: flag <= 1,
        })
    }

    pub(super) async fn old(&mut self, base: u64) -> Result<u64> {
        let old = self.number().await?;
        if old >= base {
            return Err(BAD);
        }
        Ok(old)
    }

    /// When needed, return the exact certificate before reading any roots.
    /// Otherwise consume the whole proof without interpreting its contents.
    pub(super) async fn proof(
        &mut self,
        header: &Header,
        target: &Body,
        pins: &Pins<'_>,
        old: u64,
        needed: bool,
    ) -> Result<Option<Vec<u8>>> {
        let mut cert = self.framed().await?;
        let bitmap = cert.len() + size_of::<Signature>();
        self.read(size_of::<Signature>() + pins.bitmap_len(), Some(&mut cert))
            .await?;
        let signers = pins.signer_count(&cert[bitmap..]).map_err(|_| BAD)?;
        let replies = signers.checked_mul(CosignResponse::SIZE).ok_or(LARGE)?;
        let roots = root_count(old, header.base)?
            .checked_mul(size_of::<Hash>())
            .ok_or(LARGE)?;
        let rest = replies.checked_add(roots).ok_or(LARGE)?;
        let size = (8 + cert.len()).checked_add(rest).ok_or(LARGE)?;
        if size > pins.max_catchup_len() {
            return Err(LARGE);
        }
        header.budget(target, size)?;
        if needed {
            cert.reserve_exact(replies);
            self.read(replies, Some(&mut cert)).await?;
            Ok(Some(cert))
        } else {
            self.read(rest, None).await?;
            Ok(None)
        }
    }

    pub(super) async fn roots(&mut self, old: u64, base: u64) -> Result<Vec<Hash>> {
        let len = root_count(old, base)?
            .checked_mul(size_of::<Hash>())
            .ok_or(LARGE)?;
        let mut bytes = Vec::with_capacity(len);
        self.read(len, Some(&mut bytes)).await?;
        Ok(bytes.as_chunks::<64>().0.to_vec())
    }

    /// Wait for HTTP EOF on every successful path. Only direct validation
    /// consumes the remaining data as protocol input.
    pub(super) async fn finish(mut self, mode: Tail) -> Result<Vec<u8>> {
        let mut data = Vec::new();
        let budget = MAX_BATCH_BYTES - self.consumed;
        while let Some(chunk) = self.take(usize::MAX).await? {
            match mode {
                Tail::Renewal => return Err(BAD),
                Tail::Duplicate => (),
                Tail::Direct => {
                    let required = data.len() + chunk.len();
                    if required > data.capacity() {
                        let capacity = required.max(data.capacity().saturating_mul(2)).min(budget);
                        data.reserve_exact(capacity - data.len());
                    }
                    data.extend_from_slice(&chunk);
                }
            }
        }
        Ok(data)
    }
}

#[cfg(test)]
mod tests;
