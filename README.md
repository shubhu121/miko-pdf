# Miko PDF

Miko PDF is the Rust PDF library used by Miko Desktop to combine design
artboards into a single export. The library reads, edits, and writes PDF
documents. The `miko-pdf` command-line tool also inspects, merges, and
extracts text from PDFs.

## Use the library

```toml
[dependencies]
miko-pdf = { git = "https://github.com/shubhu121/miko-pdf" }
```

```rust
use miko_pdf::Document;

fn page_count(bytes: &[u8]) -> miko_pdf::Result<usize> {
    let document = Document::load_mem(bytes)?;
    Ok(document.get_pages().len())
}
```

Miko Desktop pins a commit and disables default features. Examples for creating
documents, merging pages, and extracting text are in [examples](examples).

## Run the CLI

From a checkout, use Cargo to inspect a local PDF or list available commands.

```sh
cargo run --locked -p miko-pdf-cli -- info assets/example.pdf
cargo run --locked -p miko-pdf-cli -- --help
```

## License

Miko-specific changes use Apache-2.0. The inherited library and CLI code carry
their original MIT notice. See [LICENSE](LICENSE) for attribution and fixture
terms.
