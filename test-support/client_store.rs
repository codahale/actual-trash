//! Independent fixture editor for the v1 client store. Test inputs only.
#![allow(dead_code)]
use std::{
    fs,
    path::{Path, PathBuf},
};
use verified_garbage::hashes::sha512::Sha512;

const HEADER: usize = 38;
const LENGTH: usize = HEADER + 64 + 8;
const DIGEST: usize = LENGTH + 8;
const RECORDS: usize = DIGEST + 64;

pub fn active(path: &Path) -> usize {
    usize::from(path.join("profile.0").metadata().unwrap().len() == 0)
}

// Fail the next writer after it has prepared its local changes. Administrator
// accounts may bypass filesystem permissions, so hide the file in that case.
pub struct Block {
    file: PathBuf,
    permissions: fs::Permissions,
    hidden: bool,
}

impl Block {
    pub fn new(path: &Path) -> Self {
        let file = path.join(format!("profile.{}", 1 - active(path)));
        let permissions = file.metadata().unwrap().permissions();
        let mut locked = permissions.clone();
        locked.set_readonly(true);
        fs::set_permissions(&file, locked).unwrap();
        let hidden = fs::OpenOptions::new().write(true).open(&file).is_ok();
        if hidden {
            fs::rename(&file, path.join("blocked")).unwrap();
        }
        Self {
            file,
            permissions,
            hidden,
        }
    }
}

impl Drop for Block {
    fn drop(&mut self) {
        if self.hidden {
            fs::rename(self.file.with_file_name("blocked"), &self.file).unwrap();
        }
        fs::set_permissions(&self.file, self.permissions.clone()).unwrap();
    }
}

pub fn interrupt(path: &Path) {
    let slot = active(path);
    let bytes = fs::read(path.join(format!("profile.{slot}"))).unwrap();
    fs::write(
        path.join(format!("profile.{}", 1 - slot)),
        &bytes[..bytes.len() / 2],
    )
    .unwrap();
}

#[derive(Clone)]
pub struct Fixture {
    pub header: Vec<u8>,
    pub fields: Vec<(u8, Vec<u8>)>,
    pub view: Vec<u8>,
    pub cache: Vec<u8>,
}

impl Fixture {
    pub fn read(path: &Path) -> Self {
        let raw = fs::read(path.join(format!("profile.{}", active(path)))).unwrap();
        assert_eq!(&raw[..6], b"ATCP\x01\x00");
        let header = raw[..RECORDS].to_vec();
        let mut data = &raw[RECORDS..raw.len() - 64];
        let mut fields = Vec::new();
        while !data.is_empty() {
            let n = u64::from_be_bytes(data[1..9].try_into().unwrap()) as usize;
            fields.push((data[0], data[9..9 + n].to_vec()));
            data = &data[9 + n..];
        }
        let mut view = fs::read(path.join(format!("view.{}", header[LENGTH - 1] & 1))).unwrap();
        let cache =
            view.split_off(u64::from_be_bytes(header[LENGTH..DIGEST].try_into().unwrap()) as usize);
        Self {
            header,
            fields,
            view,
            cache,
        }
    }

    pub fn field(&mut self, tag: u8) -> &mut Vec<u8> {
        &mut self.fields.iter_mut().find(|(t, _)| *t == tag).unwrap().1
    }

    pub fn save(&self, path: &Path) {
        if !path.exists() {
            fs::create_dir(path).unwrap();
            for name in ["profile.0", "profile.1", "view.0", "view.1"] {
                fs::write(path.join(name), []).unwrap();
            }
        }
        let mut raw = self.header.clone();
        let slot = raw[29] & 1;
        let index = raw[LENGTH - 1] & 1;
        raw[LENGTH..DIGEST].copy_from_slice(&(self.view.len() as u64).to_be_bytes());
        raw[DIGEST..RECORDS].copy_from_slice(&Sha512::digest(&self.view));
        for (tag, data) in &self.fields {
            raw.push(*tag);
            raw.extend_from_slice(&(data.len() as u64).to_be_bytes());
            raw.extend_from_slice(data);
        }
        let len = (raw.len() - HEADER) as u64;
        raw[30..HEADER].copy_from_slice(&len.to_be_bytes());
        raw.extend_from_slice(&Sha512::digest(&raw));
        fs::write(path.join(format!("profile.{slot}")), raw).unwrap();
        fs::write(
            path.join(format!("view.{index}")),
            [&self.view[..], &self.cache].concat(),
        )
        .unwrap();
    }
}
