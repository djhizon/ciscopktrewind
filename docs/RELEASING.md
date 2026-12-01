# Releasing

Every release, in this order. Nothing is tagged until every box is ticked.

1. **Proof runs on real Packet Tracer** for everything the release claims, results committed under
   `proof/results/` (`proof/run_pt.py`, `proof/run_v01.py`, `proof/run_v02.py`, and the release's own).
2. **README:** check every command, output sample, claim, the "Tested with" table and the "Proven"
   numbers against this release. Update anything that changed.
3. **Demo GIF (hard rule):** if any command, output or feature shown (or worth showing) changed,
   re-record it on Packet Tracer and re-render it:
   `python docs/demo/record_session.py && python docs/demo/render_demo.py`. Check frames by eye, keep it
   under 10 MB.
4. **Versions:** `pyproject.toml` and `src/ciscopktrewind/__init__.py`; `compat.TESTED` matches what was
   actually tested.
5. **CI green** on the exact commit (tests + fresh-install).
6. **Publish:** create the GitHub release `vX.Y.Z` (the tag must equal the package version). The release
   workflow re-runs the tests, builds, and uploads to PyPI (Trusted Publishing, no tokens).
7. **Check:** `pipx install "ciscopktrewind[pt]"` in a clean folder installs the new version and
   `ciscopktrewind status` passes; the PyPI page shows the logo and demo.
