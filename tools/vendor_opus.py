"""Rebuild the pinned decoder-only Opus bundle. This is the only network step."""
from hashlib import sha256
from pathlib import Path
import subprocess
import tarfile
from tempfile import TemporaryDirectory

from opus_sources import NAME, ROOT, flags
from vendor_rtc import ARCHIVES, DEST, bundle

URL = f"https://ftp.osuosl.org/pub/xiph/releases/opus/{NAME}.tar.gz"
SHA256 = "6ffcb593207be92584df15b32466ed64bbec99109f007c82205f0194572411a1"

# Shared decoding and bitstream helpers. No encoder, neural models or SIMD.
SOURCES = {
    "src": "opus opus_decoder extensions",
    "celt": """bands celt celt_decoder cwrs entcode entdec entenc kiss_fft
               laplace mathops mdct modes pitch celt_lpc quant_bands rate vq""",
    "silk": """CNG code_signs init_decoder decode_core decode_frame decode_parameters
               decode_indices decode_pulses decoder_set_fs dec_API gain_quant
               NLSF_decode PLC shell_coder tables_gain tables_LTP tables_NLSF_CB_NB_MB
               tables_NLSF_CB_WB tables_other tables_pitch_lag tables_pulses_per_block
               NLSF_unpack stereo_MS_to_LR bwexpander_32 bwexpander decode_pitch
               inner_prod_aligned lin2log log2lin LPC_analysis_filter LPC_inv_pred_gain
               table_LSF_cos NLSF2A NLSF_stabilize pitch_est_tables resampler
               resampler_private_AR2 resampler_private_down_FIR resampler_private_IIR_FIR
               resampler_private_up2_HQ resampler_rom sort sum_sqr_shift
               stereo_decode_pred LPC_fit""",
}


def package(base: Path):
    sources = [Path(folder) / (name + ".c") for folder, names in SOURCES.items() for name in names.split()]
    # Use relative names for reproducibility across workspaces.
    deps = subprocess.check_output(["clang", "-MM", *flags(Path(".")), *sources], cwd=base, text=True)
    files = [base / token for token in deps.split() if token.endswith((".h", ".c"))]
    files += [base / "COPYING"]
    (DEST / f"{NAME}-LICENSE").write_bytes((base / "COPYING").read_bytes())
    bundle(base, files)


if __name__ == "__main__":
    ARCHIVES.mkdir(parents=True, exist_ok=True)
    DEST.mkdir(parents=True, exist_ok=True)
    archive = ARCHIVES / (NAME + ".tar.gz")
    if not archive.exists():
        subprocess.run(["curl", "-fsSL", URL, "-o", archive], check=True)
    if sha256(archive.read_bytes()).hexdigest() != SHA256:
        raise ValueError(f"Source digest mismatch for {NAME}")
    with TemporaryDirectory() as folder:
        with tarfile.open(archive) as source:
            source.extractall(folder, filter="data")
        package(Path(folder) / NAME)
