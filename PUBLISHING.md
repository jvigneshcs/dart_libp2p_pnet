# Publishing `dart_libp2p_pnet`

## Prerequisites

- Pub.dev account with upload permission for `dart_libp2p_pnet`
- `dart analyze` and `dart test` green in this package

## Publish (maintainer)

```bash
cd dart_libp2p_pnet
dart pub publish --dry-run
dart pub publish
```

## Consumer `pubspec` (Tier C)

```yaml
dependencies:
  dart_libp2p_pnet: ^0.1.0
```

## Upstream PR

Open PR to [stephanfeb/dart_libp2p_pnet](https://github.com/jvigneshcs/dart_libp2p_pnet) (or parent repo policy) with Phase 1–2 tests and README.

After merge, `dart_libp2p` should depend on `dart_libp2p_pnet: ^0.1.0` (not `path:`) before `dart_libp2p` pub publish.
