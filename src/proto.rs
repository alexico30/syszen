pub const HELPER_SOCKET_PATH: &str = "/run/syszen-helper.sock";
pub const HELPER_PROTO_MAGIC: u32 = 0x535a_484c; // "SZHL"
pub const HELPER_PROTO_VERSION: u16 = 2;

pub const HELPER_MAX_MADV_BYTES: u64 = 512 * 1024 * 1024;
pub const HELPER_MADV_CHUNK_BYTES: usize = 128 * 1024 * 1024;
pub const HELPER_MAX_IOV: usize = 64;

#[repr(u16)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HelperCmd {
    Ping = 1,
    MadvCold = 2,
    MadvPageout = 3,
    ZramCompact = 4,
    ZramRecompress = 5,
    SetGamingHw = 6,
}

impl HelperCmd {
    pub fn from_u16(v: u16) -> Option<Self> {
        match v {
            1 => Some(Self::Ping),
            2 => Some(Self::MadvCold),
            3 => Some(Self::MadvPageout),
            4 => Some(Self::ZramCompact),
            5 => Some(Self::ZramRecompress),
            6 => Some(Self::SetGamingHw),
            _ => None,
        }
    }
}

#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GpuProfile {
    Default = 0,
    FullScreen3D = 1,
    Vr = 4,
}

impl GpuProfile {
    pub fn from_u64(v: u64) -> Self {
        match v {
            1 => Self::FullScreen3D,
            4 => Self::Vr,
            _ => Self::Default,
        }
    }
}

pub const HW_FLAG_ACTIVE: u32 = 1 << 0;
pub const HW_FLAG_EPP_PERF: u32 = 1 << 1;
pub const HW_FLAG_GPU_BOOST: u32 = 1 << 2;
pub const HW_FLAG_DMA_LATENCY: u32 = 1 << 3;
pub const HW_FLAG_WATERMARK: u32 = 1 << 4;
pub const HW_FLAG_THP_DEFRAG: u32 = 1 << 5;

#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct HelperRequest {
    pub magic: u32,
    pub version: u16,
    pub cmd: u16,
    pub flags: u32,
    pub pid: i32,
    pub dma_latency_us: i32,
    pub watermark_scale: u32,
    pub starttime: u64,
    pub max_bytes: u64,
    pub arg0: u64,
}

#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct HelperResponse {
    pub magic: u32,
    pub version: u16,
    pub cmd: u16,
    pub status: i32,
    pub err_no: i32,
    pub bytes: u64,
    pub saved_bytes: u64,
    pub value: u64,
    pub reserved: u64,
}

const _: () = {
    assert!(core::mem::size_of::<HelperRequest>() == 48);
    assert!(core::mem::size_of::<HelperResponse>() == 48);
};

impl HelperRequest {
    pub fn new(cmd: HelperCmd) -> Self {
        Self {
            magic: HELPER_PROTO_MAGIC,
            version: HELPER_PROTO_VERSION,
            cmd: cmd as u16,
            flags: 0,
            pid: 0,
            dma_latency_us: 0,
            watermark_scale: 0,
            starttime: 0,
            max_bytes: 0,
            arg0: 0,
        }
    }

    pub fn as_bytes(&self) -> &[u8] {
        // SAFETY: HelperRequest is #[repr(C)] of fixed-size integers with no padding gaps.
        unsafe {
            core::slice::from_raw_parts(
                (self as *const Self).cast::<u8>(),
                core::mem::size_of::<Self>(),
            )
        }
    }

    pub fn from_bytes(buf: &[u8]) -> Option<Self> {
        if buf.len() != core::mem::size_of::<Self>() {
            return None;
        }
        let mut req = Self::new(HelperCmd::Ping);
        // SAFETY: buf length equals size_of::<HelperRequest>().
        unsafe {
            core::ptr::copy_nonoverlapping(
                buf.as_ptr(),
                (&mut req as *mut Self).cast::<u8>(),
                core::mem::size_of::<Self>(),
            );
        }
        if req.magic != HELPER_PROTO_MAGIC || req.version != HELPER_PROTO_VERSION {
            return None;
        }
        HelperCmd::from_u16(req.cmd)?;
        Some(req)
    }
}

impl HelperResponse {
    pub fn ok(cmd: HelperCmd) -> Self {
        Self {
            magic: HELPER_PROTO_MAGIC,
            version: HELPER_PROTO_VERSION,
            cmd: cmd as u16,
            status: 0,
            err_no: 0,
            bytes: 0,
            saved_bytes: 0,
            value: 0,
            reserved: 0,
        }
    }

    pub fn err(cmd: u16, err_no: i32) -> Self {
        Self {
            magic: HELPER_PROTO_MAGIC,
            version: HELPER_PROTO_VERSION,
            cmd,
            status: -1,
            err_no,
            bytes: 0,
            saved_bytes: 0,
            value: 0,
            reserved: 0,
        }
    }

    pub fn as_bytes(&self) -> &[u8] {
        // SAFETY: HelperResponse is #[repr(C)] of fixed-size integers with no padding gaps.
        unsafe {
            core::slice::from_raw_parts(
                (self as *const Self).cast::<u8>(),
                core::mem::size_of::<Self>(),
            )
        }
    }

    pub fn from_bytes(buf: &[u8]) -> Option<Self> {
        if buf.len() != core::mem::size_of::<Self>() {
            return None;
        }
        let mut resp = Self::ok(HelperCmd::Ping);
        // SAFETY: buf length equals size_of::<HelperResponse>().
        unsafe {
            core::ptr::copy_nonoverlapping(
                buf.as_ptr(),
                (&mut resp as *mut Self).cast::<u8>(),
                core::mem::size_of::<Self>(),
            );
        }
        if resp.magic != HELPER_PROTO_MAGIC || resp.version != HELPER_PROTO_VERSION {
            return None;
        }
        Some(resp)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn proto_roundtrip() {
        let mut req = HelperRequest::new(HelperCmd::MadvPageout);
        req.pid = 4242;
        req.starttime = 999_111;
        req.max_bytes = 256 * 1024 * 1024;
        req.flags = HW_FLAG_ACTIVE;
        let bytes = req.as_bytes();
        let dec = HelperRequest::from_bytes(bytes).expect("decode");
        assert_eq!(dec.pid, 4242);
        assert_eq!(dec.starttime, 999_111);
        assert_eq!(dec.max_bytes, 256 * 1024 * 1024);
        assert_eq!(HelperCmd::from_u16(dec.cmd), Some(HelperCmd::MadvPageout));
    }

    #[test]
    fn proto_rejects_bad_magic() {
        let mut raw = [0u8; 48];
        assert!(HelperRequest::from_bytes(&raw).is_none());
        raw[0] = 1;
        assert!(HelperRequest::from_bytes(&raw[..47]).is_none());
    }
}
