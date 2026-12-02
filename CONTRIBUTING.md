# Contributing

Thanks for your interest in LTS! Bug reports, ideas and pull requests are welcome.

## Before you start

- **Bugs and ideas:** open an issue. For security problems see [SECURITY.md](SECURITY.md) – please don't post them publicly.
- **Larger changes:** open an issue first, so we can agree on the approach before you spend time on it.

## Development

```bash
cargo test -p lts-core -p lts-cli          # engine + CLI
cargo clippy --workspace --all-targets -- -D warnings
cd app && npm ci && npm run tauri dev      # desktop app
VITE_MOCK=1 npm run dev                    # UI preview in the browser with demo data
```

Code, comments and documentation are written in English; the UI is translated in `app/src/lib/i18n.svelte.ts`.
Keep the engine lightweight: no work on the UI thread, bounded memory, background priority for scans.

## License of contributions

LTS is licensed under the [PolyForm Noncommercial License 1.0.0](LICENSE.md), and commercial licenses are offered
separately ([COMMERCIAL.md](COMMERCIAL.md)). To keep that possible, by submitting a contribution you confirm that
you wrote it (or have the right to submit it) and you grant the copyright holder, Marvin Ramm, a perpetual,
worldwide, royalty-free, irrevocable license to use, modify and distribute your contribution under the project's
license and under commercial licenses. You keep the copyright of your contribution.
