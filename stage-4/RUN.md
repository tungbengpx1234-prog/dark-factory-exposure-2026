# Stage 4 - Exposure Service

Build and run from `stage-4/`:

```bash
docker build -t exposure-stage4 .
docker run --rm -p 8080:8080 -e PORT=8080 exposure-stage4
```

Run tests locally:

```bash
python3 -m unittest -v test_service.py
```

The service persists runtime state in `/app/data/state.json` inside the container filesystem, so state survives a container restart that keeps the writable layer.
