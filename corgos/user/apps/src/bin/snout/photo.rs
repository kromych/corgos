//! A bounded, authorized snapshot and the exact pixels displayed for it.
use super::{capture_error, posix, save};
use alloc::{vec, vec::Vec};
use corgos_abi::posix::{BLK_PROC_MAX_BYTES, EOPNOTSUPP};
use corgos_gfx::picture::Picture;

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Format {
    Mjpeg,
    Yuy2,
}

impl Format {
    pub fn for_path(path: &str) -> Result<Self, &'static str> {
        match path.rsplit_once('.') {
            Some((_, ext)) if ext.eq_ignore_ascii_case("png") => Ok(Self::Yuy2),
            Some((_, ext))
                if ext.eq_ignore_ascii_case("jpg") || ext.eq_ignore_ascii_case("jpeg") =>
            {
                Ok(Self::Mjpeg)
            }
            _ => Err("choose .jpg for MJPEG or .png for YUY2"),
        }
    }

    pub fn extension(self) -> &'static str {
        match self {
            Self::Mjpeg => "jpg",
            Self::Yuy2 => "png",
        }
    }
}

pub(super) struct PrivateBytes(pub Vec<u8>);

impl Drop for PrivateBytes {
    fn drop(&mut self) {
        self.0.fill(0);
        core::hint::black_box(&self.0);
    }
}

pub(super) struct Photo {
    pub picture: Picture,
    jpeg: Option<PrivateBytes>,
}

impl Photo {
    pub fn from_jpeg(
        mut frame: PrivateBytes,
        len: usize,
        width: u32,
        height: u32,
    ) -> Result<Self, &'static str> {
        let (picture, data) = Picture::decode_camera_jpeg(&mut frame.0, len, width, height)
            .map_err(|_| "invalid JPEG frame")?;
        let len = data.len();
        frame.0.truncate(len);
        Ok(Self {
            picture,
            jpeg: Some(frame),
        })
    }

    pub fn jpeg(&self) -> Option<&[u8]> {
        self.jpeg.as_ref().map(|bytes| bytes.0.as_slice())
    }

    pub fn format(&self) -> Format {
        if self.jpeg.is_some() {
            Format::Mjpeg
        } else {
            Format::Yuy2
        }
    }

    /// Try the other format only on the first automatic selection. Recheck
    /// foreground ownership through the regular camera API on every request.
    pub fn take((bus, slot): (u8, u8), format: Option<Format>) -> Result<Self, &'static str> {
        let mut frame = PrivateBytes(vec![0u8; BLK_PROC_MAX_BYTES + Picture::CAMERA_JPEG_EXTRA]);
        let raw = &mut frame.0[..BLK_PROC_MAX_BYTES];
        if format != Some(Format::Yuy2) {
            match posix::camera_capture(bus, slot, raw) {
                Ok((len, width, height)) => {
                    return Self::from_jpeg(frame, len, width, height);
                }
                Err(e) if e == -EOPNOTSUPP && format.is_none() => {}
                Err(e) => return Err(capture_error(e)),
            }
        }
        let (len, width, height) =
            posix::camera_capture_yuy2(bus, slot, raw).map_err(capture_error)?;
        let data = raw.get(..len).ok_or("invalid frame length")?;
        let picture = Picture::decode_camera_yuy2(data, width, height)?;
        Ok(Self {
            picture,
            jpeg: None,
        })
    }

    pub fn write(&self, path: &str) -> Result<usize, &'static str> {
        if let Some(jpeg) = self.jpeg() {
            save(path, jpeg)?;
            return Ok(jpeg.len());
        }
        let pic = &self.picture;
        let png = PrivateBytes(corgos_gfx::png::encode_argb_png(
            &pic.pixels,
            pic.width as u32,
            pic.height as u32,
        ));
        if png.0.is_empty() {
            return Err("cannot encode PNG");
        }
        save(path, &png.0)?;
        Ok(png.0.len())
    }
}

impl Drop for Photo {
    fn drop(&mut self) {
        self.picture.pixels.fill(0);
        core::hint::black_box(&self.picture.pixels);
    }
}
