# Stage 3 - Exposure Service

Build and run from `stage-3/`:

```bash
docker build -t exposure-stage3 .
docker run --rm -p 8080:8080 -e PORT=8080 exposure-stage3
```

The service persists runtime state in `/app/data/state.json` inside the container filesystem, so state survives a container restart that keeps the writable layer.
