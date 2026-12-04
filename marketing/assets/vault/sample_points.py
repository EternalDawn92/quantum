"""
Bake the vault door model into a compact point cloud for the landing-page hero.

Model: "Bank Vault Door" by CommonSpence on Sketchfab (CC BY 4.0)
https://sketchfab.com/3d-models/bank-vault-door-66ed0c4af0284ed09363a4c35ee7ba3d

Output layout (little-endian), read by dashboard/components/VaultHero.tsx:
    uint32  N
    int16   positions[N*3]   normalised to [-1, 1] by the largest half-extent
    int8    normals[N*3]     unit normal * 127
    uint8   tone[N]          texture luminance * ambient occlusion, 0..255
Points are shuffled, so any prefix is itself a uniform sample (phones read fewer).

Usage: python sample_points.py [count] [out_path]
"""
import sys
from pathlib import Path

import numpy as np
import trimesh

COUNT = int(sys.argv[1]) if len(sys.argv) > 1 else 70000
OUT = Path(sys.argv[2]) if len(sys.argv) > 2 else Path(__file__).resolve().parents[3] / "dashboard" / "public" / "vault-points.bin"

mesh = trimesh.load(Path(__file__).with_name("bank_vault_door.glb")).to_geometry()
mat = mesh.visual.material

# Oversample, then drop faces turned away from the viewer so the front is dense.
pts, fi = trimesh.sample.sample_surface(mesh, COUNT * 3, seed=11)
nrm = mesh.face_normals[fi]
keep = nrm[:, 2] > -0.25
pts, fi, nrm = pts[keep], fi[keep], nrm[keep]

# Texture lookups at each sample's UV.
bc = trimesh.triangles.points_to_barycentric(mesh.triangles[fi], pts)
uv = (mesh.visual.uv[mesh.faces[fi]] * bc[:, :, None]).sum(1)


def lookup(img) -> np.ndarray:
    a = np.asarray(img.convert("RGB")).astype(np.float32) / 255
    h, w = a.shape[:2]
    u = np.clip((uv[:, 0] % 1) * (w - 1), 0, w - 1).astype(int)
    v = np.clip((1 - uv[:, 1] % 1) * (h - 1), 0, h - 1).astype(int)
    return a[v, u]


tone = lookup(mat.baseColorTexture) @ np.array([0.3, 0.59, 0.11])
if getattr(mat, "occlusionTexture", None) is not None:
    tone = tone * (0.35 + 0.65 * lookup(mat.occlusionTexture)[:, 0])
tone = (tone - tone.min()) / (np.ptp(tone) + 1e-6)

# Centre on the door disc (not the hinge) and normalise.
centre = pts.mean(0)
centre[0] = np.median(pts[:, 0][np.abs(nrm[:, 2]) > 0.6])
pts = pts - centre
pts /= np.abs(pts).max()

rng = np.random.default_rng(5)
order = rng.permutation(len(pts))[:COUNT]
pts, nrm, tone = pts[order], nrm[order], tone[order]

OUT.parent.mkdir(parents=True, exist_ok=True)
with open(OUT, "wb") as f:
    f.write(np.uint32(len(pts)).tobytes())
    f.write((pts * 32767).astype("<i2").tobytes())
    f.write((nrm * 127).round().astype("i1").tobytes())
    f.write((tone * 255).round().astype("u1").tobytes())
print(f"{len(pts)} points -> {OUT} ({OUT.stat().st_size / 1024:.0f} KB)")
