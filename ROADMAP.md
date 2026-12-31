---
repo: LightYagami28/redcat
tags: [roadmap]
---
# Roadmap

## Obiettivo

Harness di red-team guidato da ipotesi, con router deterministico e una libreria
curata di skill, mantenuto come copia standalone di RedCat e usato per i pentest
autorizzati di Light.

## Fatto recente

- Pubblicazione standalone 1.3.2 (2026-12-01): gate di autorizzazione, macchina
  a stati delle ipotesi con ritorni indietro, ledger dei casi append-only,
  catena di evidenze e gate d'uscita sul report.
- Router deterministico con 15 tecniche e libreria di 1687 skill raccolte da 112
  repo upstream, ordinate e senza duplicati.
- Script di verifica (`smoke.py`, `verify_index.py`, `golden_rank.py`) e hook di
  sessione; tutti gli script usano solo la libreria standard di Python.
- Documentazione: `CHANGELOG.md`, `CODE_OF_CONDUCT.md`, `docs/ARCHITECTURE.md`,
  template issue/PR, README con badge reali e attribuzione all'autore originale.

## In corso

- Branch `docs/attribuzione-autore` per l'attribuzione all'autore originale.
- Indice e ranking da correggere: su questo checkout (2026-12-23)
  `verify_index.py` e `golden_rank.py` falliscono.

## Prossimi passi

1. Correggere l'indice: `INDEX` cita `web-exploit/misc-forensics--.pyc` senza
   file e `INDEX.rank.json` non è aggiornato; poi far passare `verify_index.py`.
2. Ricalibrare il ranking: per alcune query di prova mancano le categorie attese
   in top-5 e compare un candidato vietato (`golden_rank.py`).
3. Chiudere l'attribuzione degli autori upstream e aggiornare `NOTICE.md`.
4. Correggere i comandi di installazione nel README: citano ancora l'upstream
   `aels/redcat` invece di `LightYagami28/redcat`.
5. Decidere come aggiornare la libreria: è statica e non ha release proprie.

## Problemi noti

- `verify_index.py` FAIL e `golden_rank.py` FAIL (2026-12-23); `smoke.py` PASS.
- Il README documenta l'installazione dell'upstream, non di questa copia.
- Requisito dichiarato Python 3.9+, provato con Python 3.15.2.

## Blocchi

- Decisione di Light su come mantenere una libreria di 1687 skill raccolte da
  112 repo upstream (licenze e aggiornamenti).
- Nessun token o servizio esterno richiesto dagli script.
