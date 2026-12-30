//! KVMOps: hide the cursor of this PC while the mouse is used on another one.
//!
//! Windows has no switch for this, so the system cursors are replaced by empty ones and loaded again from
//! the user's settings to show them. An application that draws its own cursor keeps it.

use std::sync::{
    Mutex, OnceLock,
    atomic::{AtomicBool, Ordering},
    mpsc::{Sender, channel},
};
use windows::Win32::UI::WindowsAndMessaging::{
    CreateCursor, OCR_APPSTARTING, OCR_CROSS, OCR_HAND, OCR_IBEAM, OCR_NO, OCR_NORMAL, OCR_SIZEALL,
    OCR_SIZENESW, OCR_SIZENS, OCR_SIZENWSE, OCR_SIZEWE, OCR_UP, OCR_WAIT, SPI_SETCURSORS,
    SetSystemCursor, SystemParametersInfoW,
};

static ENABLED: AtomicBool = AtomicBool::new(false);
static HIDDEN: AtomicBool = AtomicBool::new(false);
static WORKER: OnceLock<Mutex<Sender<()>>> = OnceLock::new();

/// Starts with a visible cursor, also when an earlier run ended while it was hidden.
pub(super) fn init() {
    HIDDEN.store(false, Ordering::SeqCst);
    wake();
}

pub(crate) fn set_enabled(enabled: bool) {
    ENABLED.store(enabled, Ordering::SeqCst);
    if !enabled {
        show();
    }
}

pub(crate) fn hide() {
    if ENABLED.load(Ordering::SeqCst) && !HIDDEN.swap(true, Ordering::SeqCst) {
        wake();
    }
}

/// Called for every mouse move, so cheap when the cursor is visible already
pub(crate) fn show() {
    if HIDDEN.swap(false, Ordering::SeqCst) {
        wake();
    }
}

/// Changing the cursors reads files, too slow for the input hooks: a thread does it
fn wake() {
    let worker = WORKER.get_or_init(|| {
        let (tx, rx) = channel();
        std::thread::spawn(move || {
            while rx.recv().is_ok() {
                while rx.try_recv().is_ok() {}
                apply(HIDDEN.load(Ordering::SeqCst));
            }
        });
        Mutex::new(tx)
    });
    let _ = worker.lock().expect("lock").send(());
}

fn apply(hidden: bool) {
    if !hidden {
        if let Err(e) =
            unsafe { SystemParametersInfoW(SPI_SETCURSORS, 0, None, Default::default()) }
        {
            log::warn!("could not show the cursor: {e}");
        }
        return;
    }
    let (and, xor) = ([0xffu8; 128], [0u8; 128]); // 32x32, one bit per pixel: fully transparent
    for id in [
        OCR_NORMAL,
        OCR_IBEAM,
        OCR_WAIT,
        OCR_CROSS,
        OCR_UP,
        OCR_SIZENWSE,
        OCR_SIZENESW,
        OCR_SIZEWE,
        OCR_SIZENS,
        OCR_SIZEALL,
        OCR_NO,
        OCR_HAND,
        OCR_APPSTARTING,
    ] {
        // SetSystemCursor takes over the cursor and destroys it, so each needs its own
        let result = unsafe {
            CreateCursor(None, 0, 0, 32, 32, and.as_ptr().cast(), xor.as_ptr().cast())
                .and_then(|c| SetSystemCursor(c, id))
        };
        if let Err(e) = result {
            log::warn!("could not hide the cursor: {e}");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;
    use windows::Win32::Graphics::Gdi::{DeleteObject, GetBitmapBits, HBITMAP};
    use windows::Win32::UI::WindowsAndMessaging::{
        GetIconInfo, HICON, ICONINFO, IDC_ARROW, LoadCursorW,
    };

    /// is the arrow that applications get now an empty one?
    fn arrow_is_empty() -> bool {
        unsafe {
            let arrow = LoadCursorW(None, IDC_ARROW).unwrap();
            let mut info = ICONINFO::default();
            GetIconInfo(HICON(arrow.0), &mut info).unwrap();
            let has_color = !info.hbmColor.is_invalid();
            let mut bits = [0u8; 128];
            GetBitmapBits(HBITMAP(info.hbmMask.0), 128, bits.as_mut_ptr().cast());
            let _ = DeleteObject(info.hbmMask.into());
            let _ = DeleteObject(info.hbmColor.into());
            !has_color && bits.iter().all(|b| *b == 0xff)
        }
    }

    /// Changes the cursor of the PC it runs on for a moment: cargo test -p input-capture -- --ignored
    #[test]
    #[ignore]
    fn hides_and_shows_the_real_cursor() {
        let wait = || std::thread::sleep(Duration::from_millis(400));
        init();
        hide();
        wait();
        assert!(!arrow_is_empty(), "off by default");
        set_enabled(true);
        hide();
        wait();
        let hidden = arrow_is_empty();
        show();
        wait();
        assert!(hidden);
        assert!(!arrow_is_empty());
        hide();
        set_enabled(false);
        wait();
        assert!(!arrow_is_empty(), "switching the setting off shows it");
    }
}
