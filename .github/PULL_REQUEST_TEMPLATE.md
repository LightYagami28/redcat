## What changes

## Why

## Type

- [ ] Fix
- [ ] Routing / library data
- [ ] Scripts
- [ ] Documentation

## Checks

- [ ] `python3 skills/redcat/scripts/smoke.py .`
- [ ] `python3 skills/redcat/scripts/verify_index.py .`
- [ ] `python3 skills/redcat/scripts/golden_rank.py .` (if ranker data changed)
- [ ] `library/INDEX.rank.json` regenerated with `build_rank.py` (if `INDEX.tsv`
  changed)

## Safety checklist

- [ ] No real target data, credentials, scope documents or engagement artifacts
- [ ] Upstream license and provenance updated for new library content
- [ ] Documentation updated (README, CHANGELOG, `docs/ARCHITECTURE.md`) when
  behavior changes
