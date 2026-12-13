//! Linux Wayland `DMA-BUF` / `memfd` (`SCM_RIGHTS`) zero-copy surface transport.

use anyhow::{Context, Result, bail};
use browser_core::RenderedFrameMeta;
use std::ffi::CString;
use std::fs::File;
use std::io::Write;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::net::UnixStream;

/// Metadata and file descriptors for a Linux `DMA-BUF` or `memfd` exported by `engine-host`.
#[derive(Debug)]
pub struct DmaBufSurfaceFrame {
    pub meta: RenderedFrameMeta,
    pub dmabuf_fd: OwnedFd,
    pub stride: u32,
    pub offset: u32,
    pub drm_fourcc: u32,
    pub drm_modifier: u64,
    pub sync_fd: Option<OwnedFd>,
}

/// Allocates an anonymous `memfd` buffer populated with `pixels` for zero-copy SHM transport.
pub fn create_memfd_buffer(label: &str, pixels: &[u8]) -> Result<OwnedFd> {
    let c_label = CString::new(label).context("memfd label contains NUL byte")?;
    // SAFETY: Standard Linux `memfd_create` with `MFD_CLOEXEC`.
    let raw_fd = unsafe { libc::memfd_create(c_label.as_ptr(), libc::MFD_CLOEXEC) };
    if raw_fd < 0 {
        return Err(std::io::Error::last_os_error()).context("memfd_create failed");
    }
    // SAFETY: `raw_fd` is a valid owned file descriptor returned by `memfd_create`.
    let mut file = unsafe { File::from_raw_fd(raw_fd) };
    file.write_all(pixels).context("write pixels to memfd")?;
    Ok(OwnedFd::from(file))
}

/// Sends a single marker byte and an attached file descriptor over `SCM_RIGHTS`.
pub fn send_fd_over_unix(stream: &UnixStream, marker: u8, fd: &OwnedFd) -> Result<()> {
    let mut byte = [marker];
    let mut iov = libc::iovec {
        iov_base: byte.as_mut_ptr().cast(),
        iov_len: byte.len(),
    };
    // SAFETY: `CMSG_SPACE` is a pure size calculation for one `c_int` fd.
    let cmsg_space =
        unsafe { libc::CMSG_SPACE(std::mem::size_of::<libc::c_int>() as u32) } as usize;
    let mut cmsg_buf = vec![0u8; cmsg_space];
    // SAFETY: Zeroed `msghdr` populated with valid `iov` and `cmsg_buf` pointers.
    let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
    msg.msg_iov = &mut iov;
    msg.msg_iovlen = 1;
    msg.msg_control = cmsg_buf.as_mut_ptr().cast();
    msg.msg_controllen = cmsg_buf.len() as _;

    // SAFETY: `msg` and `cmsg_buf` are live for the duration of `sendmsg`.
    let sent = unsafe {
        let cmsg = libc::CMSG_FIRSTHDR(&msg);
        if cmsg.is_null() {
            bail!("CMSG_FIRSTHDR returned null while building SCM_RIGHTS message");
        }
        (*cmsg).cmsg_level = libc::SOL_SOCKET;
        (*cmsg).cmsg_type = libc::SCM_RIGHTS;
        (*cmsg).cmsg_len = libc::CMSG_LEN(std::mem::size_of::<libc::c_int>() as u32) as _;
        let fd_val = fd.as_raw_fd();
        std::ptr::copy_nonoverlapping(
            (&fd_val as *const libc::c_int).cast::<u8>(),
            libc::CMSG_DATA(cmsg),
            std::mem::size_of::<libc::c_int>(),
        );
        libc::sendmsg(stream.as_raw_fd(), &msg, 0)
    };
    if sent != 1 {
        return Err(std::io::Error::last_os_error()).context("sendmsg(SCM_RIGHTS) failed");
    }
    Ok(())
}

/// Receives a marker byte and an attached file descriptor over `SCM_RIGHTS`.
pub fn recv_fd_over_unix(stream: &UnixStream) -> Result<(u8, OwnedFd)> {
    let mut byte = [0u8; 1];
    let mut iov = libc::iovec {
        iov_base: byte.as_mut_ptr().cast(),
        iov_len: byte.len(),
    };
    // SAFETY: `CMSG_SPACE` is a pure size calculation for one `c_int` fd.
    let cmsg_space =
        unsafe { libc::CMSG_SPACE(std::mem::size_of::<libc::c_int>() as u32) } as usize;
    let mut cmsg_buf = vec![0u8; cmsg_space];
    // SAFETY: Zeroed `msghdr` populated with valid `iov` and `cmsg_buf` pointers.
    let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
    msg.msg_iov = &mut iov;
    msg.msg_iovlen = 1;
    msg.msg_control = cmsg_buf.as_mut_ptr().cast();
    msg.msg_controllen = cmsg_buf.len() as _;

    // SAFETY: `msg` and `cmsg_buf` are live for the duration of `recvmsg`; received fd is wrapped
    // in `OwnedFd`.
    let raw_fd = unsafe {
        let n = libc::recvmsg(stream.as_raw_fd(), &mut msg, libc::MSG_CMSG_CLOEXEC);
        if n != 1 {
            return Err(std::io::Error::last_os_error()).context("recvmsg(SCM_RIGHTS) failed");
        }
        let cmsg = libc::CMSG_FIRSTHDR(&msg);
        if cmsg.is_null()
            || (*cmsg).cmsg_level != libc::SOL_SOCKET
            || (*cmsg).cmsg_type != libc::SCM_RIGHTS
        {
            bail!("recvmsg did not deliver an SCM_RIGHTS control message");
        }
        let mut fd_val: libc::c_int = -1;
        std::ptr::copy_nonoverlapping(
            libc::CMSG_DATA(cmsg),
            (&mut fd_val as *mut libc::c_int).cast::<u8>(),
            std::mem::size_of::<libc::c_int>(),
        );
        if fd_val < 0 {
            bail!("recvmsg delivered an invalid file descriptor ({fd_val})");
        }
        fd_val
    };
    // SAFETY: `raw_fd` is a newly received valid file descriptor with `MSG_CMSG_CLOEXEC`.
    Ok((byte[0], unsafe { OwnedFd::from_raw_fd(raw_fd) }))
}
