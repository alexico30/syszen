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
pub const HW_FLAG_ALL: u32 = HW_FLAG_ACTIVE
    | HW_FLAG_EPP_PERF
    | HW_FLAG_GPU_BOOST
    | HW_FLAG_DMA_LATENCY
    | HW_FLAG_WATERMARK
    | HW_FLAG_THP_DEFRAG;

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

    /// Strict per-command field validation for the privileged helper.
    ///
    /// The wire format is fixed-size, so unused fields are part of the
    /// interface: accepting garbage there would let ambiguous requests
    /// acquire meaning later. Attached descriptors are likewise valid
    /// only for the two madvise commands that require a pidfd.
    pub fn validate(&self, has_attached_fd: bool) -> bool {
        if self.magic != HELPER_PROTO_MAGIC || self.version != HELPER_PROTO_VERSION {
            return false;
        }
        let Some(cmd) = HelperCmd::from_u16(self.cmd) else {
            return false;
        };
        match cmd {
            HelperCmd::Ping => {
                !has_attached_fd
                    && self.flags == 0
                    && self.pid == 0
                    && self.dma_latency_us == 0
                    && self.watermark_scale == 0
                    && self.starttime == 0
                    && self.max_bytes == 0
                    && self.arg0 == 0
            }
            HelperCmd::MadvCold | HelperCmd::MadvPageout => {
                has_attached_fd
                    && self.flags == 0
                    && self.pid > 1
                    && self.dma_latency_us == 0
                    && self.watermark_scale == 0
                    && self.starttime != 0
                    && (1..=HELPER_MAX_MADV_BYTES).contains(&self.max_bytes)
                    && self.arg0 == 0
            }
            HelperCmd::ZramCompact => {
                !has_attached_fd
                    && self.flags == 0
                    && self.pid == 0
                    && self.dma_latency_us == 0
                    && self.watermark_scale == 0
                    && self.starttime == 0
                    && (1..=4 * 1024 * 1024 * 1024).contains(&self.max_bytes)
                    && self.arg0 == 0
            }
            HelperCmd::ZramRecompress => {
                !has_attached_fd
                    && self.flags == 0
                    && self.pid == 0
                    && self.dma_latency_us == 0
                    && self.watermark_scale == 0
                    && self.starttime == 0
                    && self.max_bytes == 0
                    && self.arg0 == 0
            }
            HelperCmd::SetGamingHw => {
                if has_attached_fd
                    || self.pid != 0
                    || self.starttime != 0
                    || self.max_bytes != 0
                    || self.flags & !HW_FLAG_ALL != 0
                    || !matches!(self.arg0, 0 | 1 | 4)
                {
                    return false;
                }
                if self.flags & HW_FLAG_ACTIVE == 0 {
                    // Restore request: every optional field must be zero, so a
                    // partial "restore with defaults" cannot silently skip a
                    // knob the boost had changed. Documented in SECURITY.md.
                    self.flags == 0
                        && self.arg0 == 0
                        && self.dma_latency_us == 0
                        && self.watermark_scale == 0
                } else {
                    // RULE optional-knob-non-fatal / audit-2026-12-20 P2-6: a
                    // field is only required to be in range when its knob is
                    // actually requested. An ACTIVE apply that asks for EPP
                    // alone must not be forced to invent watermark/dma values.
                    if self.flags & HW_FLAG_DMA_LATENCY != 0
                        && !(0..=1000).contains(&self.dma_latency_us)
                    {
                        return false;
                    }
                    if self.flags & HW_FLAG_WATERMARK != 0
                        && !(10..=200).contains(&self.watermark_scale)
                    {
                        return false;
                    }
                    true
                }
            }
        }
    }
}

impl HelperRequest {
    /// Hardware restore (boost off). Rollback requests bypass client
    /// backoff and helper rate limits so they are never delayed by a
    /// cooldown earned by an earlier failed or rate-limited call.
    pub fn is_hw_restore(&self) -> bool {
        self.cmd == HelperCmd::SetGamingHw as u16 && self.flags == 0 && self.validate(false)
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

    pub fn validate_for(&self, expected: HelperCmd) -> bool {
        if self.magic != HELPER_PROTO_MAGIC
            || self.version != HELPER_PROTO_VERSION
            || self.cmd != expected as u16
            || self.reserved != 0
        {
            return false;
        }
        match self.status {
            0 => self.err_no == 0,
            -1 => (1..=4095).contains(&self.err_no),
            _ => false,
        }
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
    fn response_validation_requires_matching_cmd_and_consistent_status() {
        let mut resp = HelperResponse::ok(HelperCmd::Ping);
        assert!(resp.validate_for(HelperCmd::Ping));
        assert!(!resp.validate_for(HelperCmd::MadvCold));

        resp.err_no = 11;
        assert!(!resp.validate_for(HelperCmd::Ping));

        resp = HelperResponse::err(HelperCmd::Ping as u16, 11);
        assert!(resp.validate_for(HelperCmd::Ping));

        resp.reserved = 1;
        assert!(!resp.validate_for(HelperCmd::Ping));
    }

    #[test]
    fn proto_rejects_bad_magic() {
        let mut raw = [0u8; 48];
        assert!(HelperRequest::from_bytes(&raw).is_none());
        raw[0] = 1;
        assert!(HelperRequest::from_bytes(&raw[..47]).is_none());
    }

    #[test]
    fn proto_validation_is_strict_per_command() {
        assert!(HelperRequest::new(HelperCmd::Ping).validate(false));
        let mut ping = HelperRequest::new(HelperCmd::Ping);
        ping.max_bytes = 1;
        assert!(!ping.validate(false));
        assert!(!HelperRequest::new(HelperCmd::Ping).validate(true));

        let mut madv = HelperRequest::new(HelperCmd::MadvPageout);
        madv.pid = 4242;
        madv.starttime = 999_111;
        madv.max_bytes = HELPER_MAX_MADV_BYTES;
        assert!(madv.validate(true));
        assert!(!madv.validate(false));
        madv.max_bytes += 1;
        assert!(!madv.validate(true));
        madv.max_bytes = 1;
        madv.flags = HW_FLAG_ACTIVE;
        assert!(!madv.validate(true));

        let mut compact = HelperRequest::new(HelperCmd::ZramCompact);
        compact.max_bytes = 128 * 1024 * 1024;
        assert!(compact.validate(false));
        assert!(!compact.validate(true));
        let mut recompress = HelperRequest::new(HelperCmd::ZramRecompress);
        assert!(recompress.validate(false));
        recompress.max_bytes = 1;
        assert!(!recompress.validate(false));

        let mut gaming = HelperRequest::new(HelperCmd::SetGamingHw);
        assert!(gaming.validate(false));
        gaming.arg0 = 1;
        assert!(!gaming.validate(false));
        gaming.flags = HW_FLAG_ACTIVE | HW_FLAG_GPU_BOOST | HW_FLAG_WATERMARK;
        gaming.dma_latency_us = 18;
        gaming.watermark_scale = 50;
        assert!(gaming.validate(false));
        gaming.flags |= 1 << 31;
        assert!(!gaming.validate(false));
        gaming.flags &= !(1 << 31);
        gaming.arg0 = 2;
        assert!(!gaming.validate(false));

        let mut bad_magic = HelperRequest::new(HelperCmd::Ping);
        bad_magic.magic = 0;
        assert!(!bad_magic.validate(false));
        let mut bad_version = HelperRequest::new(HelperCmd::Ping);
        bad_version.version = HELPER_PROTO_VERSION + 1;
        assert!(!bad_version.validate(false));

        assert!(HelperRequest::new(HelperCmd::SetGamingHw).is_hw_restore());
        let mut active = HelperRequest::new(HelperCmd::SetGamingHw);
        active.flags = HW_FLAG_ACTIVE;
        assert!(!active.is_hw_restore());
        assert!(!HelperRequest::new(HelperCmd::Ping).is_hw_restore());
    }

    // RULE optional-knob-non-fatal / audit-2026-12-20 P2-6: fields are only
    // range-checked when their knob is actually requested. An ACTIVE apply
    // that lifts the EPP floor alone must not be forced to invent watermark/dma
    // values, and those same fields must be zero on a restore.
    #[test]
    fn set_gaming_hw_validates_only_requested_knobs() {
        let mut epp_only = HelperRequest::new(HelperCmd::SetGamingHw);
        epp_only.flags = HW_FLAG_ACTIVE | HW_FLAG_EPP_PERF;
        // No dma / watermark requested: their zero defaults are acceptable.
        assert!(epp_only.validate(false));
        // If DMA is requested, its range is enforced.
        epp_only.flags |= HW_FLAG_DMA_LATENCY;
        epp_only.dma_latency_us = 5_000;
        assert!(!epp_only.validate(false));
        epp_only.dma_latency_us = 18;
        assert!(epp_only.validate(false));
        // Watermark range is enforced only when requested.
        epp_only.flags |= HW_FLAG_WATERMARK;
        epp_only.watermark_scale = 5;
        assert!(!epp_only.validate(false));
        epp_only.watermark_scale = 50;
        assert!(epp_only.validate(false));

        // Restore must still reject leftover non-zero optional fields.
        let mut restore = HelperRequest::new(HelperCmd::SetGamingHw);
        restore.dma_latency_us = 18;
        assert!(!restore.validate(false));
        restore.dma_latency_us = 0;
        assert!(restore.validate(false));
    }
}
