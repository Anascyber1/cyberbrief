# CyberBrief

A daily morning digest of the cybersecurity news that matters. A GitHub Actions job runs every morning: it pulls major security news feeds and CISA's Known Exploited Vulnerabilities catalog, ranks stories by importance, and publishes the result to GitHub Pages.

- Change sources: edit `FEEDS` in `cyberbrief.py`.
- Change what counts as important: edit `SIGNALS` / `NOISE` in `cyberbrief.py`.
- Refresh now: Actions → Daily CyberBrief → Run workflow.
- Claude-written summaries (optional): add an `ANTHROPIC_API_KEY` repository secret.
