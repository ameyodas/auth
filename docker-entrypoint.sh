#!/bin/sh
set -e

# Bring the database schema up to date before starting the service
alembic upgrade head

exec "$@"
