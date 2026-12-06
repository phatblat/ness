[default]
_default:
    @just --list

# Install pinned tools
[group('configuration')]
deps:
    mise install

# Build a debug binary
[group('build')]
build:
    cargo build --locked

# Build an optimized binary at target/release/ness
[group('build')]
release:
    cargo build --release --locked

# Run unit and fixture-engine tests
[group('tests')]
test:
    cargo test --locked

# Run every gate
[group('checks')]
check: test
