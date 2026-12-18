"""Batch Authenticode signature status for executable paths via PowerShell."""
from __future__ import annotations

import os
from .powershell import ps_json_file

_SCRIPT = r"""
$paths = @()
if (Test-Path -LiteralPath $env:CS_INPUT) {
  $paths = @(Get-Content -LiteralPath $env:CS_INPUT -Raw -Encoding UTF8 | ConvertFrom-Json)
}
$out = @()
foreach ($p in $paths) {
  if (-not $p) { continue }
  $s = Get-AuthenticodeSignature -LiteralPath $p -ErrorAction SilentlyContinue
  if ($null -eq $s) {
    $out += [pscustomobject]@{ path=$p; status='Missing'; signer='' }
  } else {
    $signer = ''
    if ($s.SignerCertificate) { $signer = [string]$s.SignerCertificate.Subject }
    $out += [pscustomobject]@{ path=$p; status=[string]$s.Status; signer=$signer }
  }
}
$out | ConvertTo-Json -Depth 3 -Compress
"""


def batch_signature_status(paths: list[str], timeout: int = 45) -> dict[str, dict]:
    existing = []
    seen = set()
    for p in paths:
        if not p or p.lower() in seen:
            continue
        seen.add(p.lower())
        if os.path.isfile(p):
            existing.append(p)
    if not existing:
        return {}
    # Keep batches bounded so a huge startup set cannot stall triage.
    existing = existing[:120]
    data = ps_json_file(_SCRIPT, existing, timeout=timeout)
    if isinstance(data, dict):
        data = [data]
    result: dict[str, dict] = {}
    for item in data or []:
        if not isinstance(item, dict) or not item.get("path"):
            continue
        result[os.path.normcase(os.path.abspath(item["path"]))] = {
            "status": item.get("status") or "Unknown",
            "signer": item.get("signer") or "",
        }
    return result


def lookup(status_map: dict[str, dict], path: str | None) -> dict | None:
    if not path:
        return None
    return status_map.get(os.path.normcase(os.path.abspath(path)))
