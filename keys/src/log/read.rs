use super::{Error, Publisher};
use crate::tlog::{EventTile, HashTile, TILE_WIDTH};

/// The storage coordinate and exact width in the current snapshot.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Tile {
    Hash(HashTile),
    Events(EventTile),
}

impl Tile {
    /// Canonical §7.2 path for this tile at its snapshot width.
    pub fn path(self) -> String {
        fn path(level: impl std::fmt::Display, index: u64, width: usize) -> String {
            if width == TILE_WIDTH {
                format!("/tile/{level}/{index}")
            } else {
                format!("/tile/{level}/{index}.p/{width}")
            }
        }

        match self {
            Self::Hash(t) => path(t.level(), t.index(), t.width()),
            Self::Events(t) => path("entries", t.index(), t.width()),
        }
    }
}

/// A validated §7.2 read. The requested width can be smaller than the
/// current tile width, including when the stored tile has become full.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Read {
    Checkpoint,
    Prefix { tile: Tile, width: usize },
}

fn number(text: &str) -> Result<u64, Error> {
    if (text.len() > 1 && text.starts_with('0')) || !text.as_bytes().iter().all(u8::is_ascii_digit)
    {
        return Err(Error::MalformedPath);
    }
    text.parse().map_err(|_| Error::MalformedPath)
}

impl Read {
    /// Pass the raw endpoint path relative to the configured base and the
    /// committed tree size. Invalid integer syntax is 400 even if the tile
    /// would be unavailable. Missing tiles and levels above seven are 404.
    pub fn parse(path: &str, size: u64) -> Result<Self, Error> {
        if path == "/checkpoint" {
            return Ok(Self::Checkpoint);
        }
        let path = path.strip_prefix("/tile/").ok_or(Error::NotFound)?;
        let (level, tail) = path.split_once('/').ok_or(Error::MalformedPath)?;
        let (index, width) = match tail.split_once(".p/") {
            None => (number(tail)?, TILE_WIDTH),
            Some((index, width)) => {
                let width = number(width)?;
                if !(1..TILE_WIDTH as u64).contains(&width) {
                    return Err(Error::MalformedPath);
                }
                (number(index)?, width as usize)
            }
        };
        let tile = if level == "entries" {
            let tile = EventTile::for_size(size, index).filter(|t| t.width() >= width);
            Tile::Events(tile.ok_or(Error::NotFound)?)
        } else {
            let tile =
                HashTile::for_size(size, number(level)?, index).filter(|t| t.width() >= width);
            Tile::Hash(tile.ok_or(Error::NotFound)?)
        };
        Ok(Self::Prefix { tile, width })
    }

    /// Supply the tile from the same snapshot used to parse the request.
    /// Missing or corrupt storage for a committed tile is an internal error.
    pub fn serve<'a>(
        self,
        publisher: &'a Publisher<'_>,
        lookup: impl FnOnce(Tile) -> Option<&'a [u8]>,
    ) -> Result<&'a [u8], Error> {
        let Self::Prefix { tile, width } = self else {
            return publisher.snapshot().published.ok_or(Error::NotFound);
        };
        let bytes = lookup(tile).ok_or(crate::tlog::Error::InvalidTile)?;
        Ok(match tile {
            Tile::Hash(t) => t.prefix(bytes, width)?,
            Tile::Events(t) => t.prefix(bytes, width)?,
        })
    }
}
