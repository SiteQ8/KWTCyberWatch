# Relay feed

This project no longer publishes a feed here. In your own copy, `scripts/ct_snapshot.py` or the workflow
`.github/workflows/ct-relay.yml` can write `latest.json` and `archive/*.json`, and the console then reads them.
They hold hostnames from publicly logged certificates that matched a watch word, with heuristic scores. They are
not accusations. Read `DISCLAIMER.md` at the root before you publish them.
