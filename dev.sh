#!/usr/bin/env bash
set -euo pipefail
docker context use rancher-desktop
cd "$(dirname "$0")"

usage() {
  echo "Usage: $0 [up|down|build|restart|logs|ps]"
  echo ""
  echo "  up        Build and start the containers (default)"
  echo "  down      Stop and remove the containers"
  echo "  build     Rebuild the images without starting"
  echo "  restart   Restart the containers"
  echo "  logs      Follow the logs in real time"
  echo "  ps        Show container status"
}

CMD="${1:-up}"

case "$CMD" in
  up)
    echo "→ Building and starting containers..."
    docker compose build
    docker compose up -d
    echo ""
    echo "✓ Available at http://localhost:8080"
    echo "  Backend API: http://localhost:8080/api"
    echo "  Logs: $0 logs"
    ;;
  down)
    echo "→ Stopping containers..."
    docker compose down
    ;;
  build)
    echo "→ Building images..."
    docker compose build
    echo "✓ Images built"
    ;;
  restart)
    echo "→ Restarting containers..."
    docker compose restart
    ;;
  logs)
    docker compose logs -f
    ;;
  ps)
    docker compose ps
    ;;
  *)
    echo "Unknown command: $CMD"
    usage
    exit 1
    ;;
esac
