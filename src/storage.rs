//! Writing pieces to disk.
//!
//! The storage maps the torrent's flat byte stream onto one file (single
//! file torrents) or a directory tree (multi-file torrents). Padding files
//! are part of the byte stream but are discarded instead of being stored.
//! Files excluded by a BEP 53 selection are discarded the same way.

use crate::metadata::{FileSelection, TorrentInfo};
use std::fs::{self, File, OpenOptions};
use std::io::{self, Write};
#[cfg(not(any(unix, windows)))]
use std::io::{Read, Seek, SeekFrom};
use std::path::Path;

/// Write `data` to `file` starting at `offset`, without moving the file's
/// shared cursor.
///
/// Positioned writes (`pwrite` on Unix) skip the `lseek` every write
/// previously paid and leave the cursor wherever it was, so an interleaved
/// read (a peer being served while a piece completes) can never disturb a
/// write, or the other way around.
#[cfg(unix)]
fn positioned_write(file: &File, offset: u64, data: &[u8]) -> io::Result<()> {
    use std::os::unix::fs::FileExt;
    file.write_all_at(data, offset)
}

/// Read from `file` starting at `offset` into `buffer`, without moving the
/// file's shared cursor.
#[cfg(unix)]
fn positioned_read(file: &File, offset: u64, buffer: &mut [u8]) -> io::Result<()> {
    use std::os::unix::fs::FileExt;
    file.read_exact_at(buffer, offset)
}

/// [`positioned_write`] for Windows: `seek_write` may write fewer bytes than
/// asked, so the remaining span is retried at the advanced offset.
#[cfg(windows)]
fn positioned_write(file: &File, mut offset: u64, mut data: &[u8]) -> io::Result<()> {
    use std::os::windows::fs::FileExt;
    while !data.is_empty() {
        let written = file.seek_write(data, offset)?;
        if written == 0 {
            return Err(io::Error::new(
                io::ErrorKind::WriteZero,
                "could not write to the torrent file",
            ));
        }
        data = &data[written..];
        offset += written as u64;
    }
    Ok(())
}

/// [`positioned_read`] for Windows: `seek_read` may read fewer bytes than
/// asked, so the remaining span is retried until the buffer is full.
#[cfg(windows)]
fn positioned_read(file: &File, mut offset: u64, mut buffer: &mut [u8]) -> io::Result<()> {
    use std::os::windows::fs::FileExt;
    while !buffer.is_empty() {
        let read = file.seek_read(buffer, offset)?;
        if read == 0 {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "could not read the torrent file",
            ));
        }
        buffer = &mut buffer[read..];
        offset += read as u64;
    }
    Ok(())
}

/// Fall back to explicit seeks on platforms without positioned I/O in the
/// standard library. Storage is used behind a mutex, so the shared cursor
/// stays consistent.
#[cfg(not(any(unix, windows)))]
fn positioned_write(file: &mut File, offset: u64, data: &[u8]) -> io::Result<()> {
    file.seek(SeekFrom::Start(offset))?;
    file.write_all(data)
}

/// See [`positioned_write`]: the same seek-based fallback for reads.
#[cfg(not(any(unix, windows)))]
fn positioned_read(file: &mut File, offset: u64, buffer: &mut [u8]) -> io::Result<()> {
    file.seek(SeekFrom::Start(offset))?;
    file.read_exact(buffer)
}

struct Slot {
    /// `None` for padding regions, which are skipped.
    file: Option<File>,
    start: u64,
    length: u64,
}

/// A torrent's on-disk representation.
pub struct Storage {
    slots: Vec<Slot>,
    total_length: u64,
    /// BEP 53 selection, absent when every file is stored.
    selection: Option<FileSelection>,
}

impl Storage {
    /// Create the output file(s), pre-sizing them to the torrent's lengths.
    pub fn create(root: &Path, info: &TorrentInfo) -> io::Result<Self> {
        Self::create_with_selection(root, info, None)
    }

    /// Create the output file(s), storing only the selected files.
    ///
    /// Writes to unselected files (like writes to padding) are discarded, but
    /// their bytes stay part of the torrent's offset space.
    pub fn create_with_selection(
        root: &Path,
        info: &TorrentInfo,
        selection: Option<&FileSelection>,
    ) -> io::Result<Self> {
        let mut slots = Vec::with_capacity(info.files.len());
        let mut start = 0u64;
        for (index, entry) in info.files.iter().enumerate() {
            let path = if info.is_multi {
                root.join(&entry.path)
            } else {
                root.to_path_buf()
            };
            let selected = selection
                .map(|selection| selection.is_selected(index))
                .unwrap_or(true);
            let file = if entry.padding || !selected {
                None
            } else {
                if let Some(parent) = path.parent() {
                    if !parent.as_os_str().is_empty() {
                        fs::create_dir_all(parent)?;
                    }
                }
                let file = OpenOptions::new()
                    .create(true)
                    .truncate(false)
                    .read(true)
                    .write(true)
                    .open(&path)?;
                // Never truncate a file that is already longer: it may hold
                // data from an earlier run. Only grow it to the torrent's size.
                if file.metadata()?.len() < entry.length {
                    file.set_len(entry.length)?;
                }
                Some(file)
            };
            slots.push(Slot {
                file,
                start,
                length: entry.length,
            });
            start += entry.length;
        }
        Ok(Storage {
            slots,
            total_length: start,
            selection: selection.cloned(),
        })
    }

    pub fn total_length(&self) -> u64 {
        self.total_length
    }

    /// The BEP 53 selection this storage was created with, if any.
    pub fn selection(&self) -> Option<&FileSelection> {
        self.selection.as_ref()
    }

    /// Write bytes at an absolute offset in the torrent's byte stream.
    ///
    /// Each file span is one positioned write, so a piece that fits in one
    /// file costs a single `pwrite` (previously `lseek` + `write`); the
    /// kernel's page cache buffers it, matching the pre-sized sparse files
    /// this module creates. No userspace buffering is used, so bytes are
    /// readable the moment the write returns (upload serving, resume scans).
    pub fn write_at(&mut self, mut offset: u64, mut data: &[u8]) -> io::Result<()> {
        let mut index = self
            .slots
            .partition_point(|slot| slot.start + slot.length <= offset);
        while !data.is_empty() {
            let slot = self.slots.get_mut(index).ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "write beyond the end of the torrent",
                )
            })?;
            if offset < slot.start {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "write across a gap in the torrent",
                ));
            }
            let within = offset - slot.start;
            let available = slot.length - within;
            let take = (available as usize).min(data.len());
            if take == 0 {
                index += 1;
                continue;
            }
            if let Some(file) = &mut slot.file {
                positioned_write(file, within, &data[..take])?;
            }
            offset += take as u64;
            data = &data[take..];
            index += 1;
        }
        Ok(())
    }

    /// Read bytes at an absolute offset, filling padding regions with zeros.
    ///
    /// Each file span is one positioned read (`pread`), so a block served to
    /// a peer or a piece checked at resume costs one syscall per span.
    pub fn read_at(&mut self, mut offset: u64, mut buffer: &mut [u8]) -> io::Result<()> {
        let mut index = self
            .slots
            .partition_point(|slot| slot.start + slot.length <= offset);
        while !buffer.is_empty() {
            let slot = self.slots.get_mut(index).ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "read beyond the end of the torrent",
                )
            })?;
            if offset < slot.start {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "read across a gap in the torrent",
                ));
            }
            let within = offset - slot.start;
            let available = slot.length - within;
            let take = (available as usize).min(buffer.len());
            if take == 0 {
                index += 1;
                continue;
            }
            match &mut slot.file {
                Some(file) => positioned_read(file, within, &mut buffer[..take])?,
                None => buffer[..take].fill(0),
            }
            offset += take as u64;
            buffer = &mut buffer[take..];
            index += 1;
        }
        Ok(())
    }

    /// Flush all open files.
    pub fn flush(&mut self) -> io::Result<()> {
        for slot in &mut self.slots {
            if let Some(file) = &mut slot.file {
                file.flush()?;
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests;
