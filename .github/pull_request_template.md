## Change

<!-- Describe the problem, affected audit dimension(s), and resulting behavior. -->

## Verification

- Command: `python -B -m unittest discover -s tests -v`
- Result:

## Scope & Checklist

- [ ] Core `aar_diff/` changes use only Python 3.11+ standard library modules.
- [ ] Claims remain strictly within static binary diffing (no runtime/device acceptance claims).
- [ ] Updated `README.md` and `README.zh-CN.md` consistently if CLI flags, schemas, or behavior changed.
- [ ] Existing `--out` directories remain strictly protected against overwriting.
