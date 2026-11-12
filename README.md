# HTTP Router in Go

A lightweight, configuration-driven HTTP reverse proxy written in Go. Routes are declared in `api.yaml`, then forwarded to their configured upstream services by the gateway.

## Features

- YAML-based route configuration
- HTTP method and path matching through Go's `net/http` `ServeMux`
- Reverse proxying with `httputil.NewSingleHostReverseProxy`
- Separate upstream targets for each route
- Connection pooling and keep-alive transport settings
- Startup logging for registered routes and gateway status

## Requirements

- Go 1.26.3 or compatible
- Reachable upstream HTTP services

## Getting started

1. Clone the repository:

   ```bash
   git clone https://github.com/IndikaMadhushan/http_router_in_go.git
   cd http_router_in_go
   ```

2. Download dependencies:

   ```bash
   go mod download
   ```

3. Configure routes in `api.yaml`.

4. Start the gateway:

   ```bash
   go run .
   ```

The gateway listens on `http://localhost:8080`.

## Configuration

`api.yaml` contains gateway metadata and a list of resources:

```yaml
name: core-api-gateway
version: 1.0.0
resources:
  - path: /api/v1/users
    method: GET
    upstream: http://localhost:9001
```

Each resource requires:

| Field | Description |
| --- | --- |
| `path` | Incoming request path. Go `ServeMux` patterns, including `{id}` path wildcards, are supported. |
| `method` | HTTP method to match, such as `GET` or `POST`. |
| `upstream` | Base URL of the service receiving the proxied request. |

The current sample configuration forwards users, products, orders, analytics, and health routes to `http://localhost:9001`. Ensure that service is running before making requests.

## Example requests

```bash
curl http://localhost:8080/api/v1/health
curl http://localhost:8080/api/v1/users
curl -X POST http://localhost:8080/api/v1/users \\
  -H 'Content-Type: application/json' \\
  -d '{"name":"Ada"}'
```

The gateway preserves the incoming request method, path, headers, and body while forwarding the request to the selected upstream.

## Project structure

```text
.
├── api.yaml   # Route and upstream configuration
├── go.mod     # Go module definition
├── go.sum     # Dependency checksums
└── main.go    # Gateway and reverse-proxy implementation
```

## Notes

- The application reads `api.yaml` from the current working directory at startup.
- The server binds to port `8080`; changing the port currently requires a source change.
- Invalid configuration files and upstream URLs cause the application to exit with an error.

## License

No license has been specified for this repository yet.