// Compose files for the add-a-resource flow's checks: one the sample API accepts, one with two problems.
export const COMPOSE_OK = `services:
  umami:
    image: ghcr.io/umami-software/umami:postgresql-v2.15.1
    ports:
      - "3000"
    environment:
      DATABASE_URL: postgresql://umami:\${UMAMI_DB_PASSWORD}@umami-db:5432/umami
      APP_SECRET: \${UMAMI_APP_SECRET}
    depends_on:
      - umami-db
  umami-db:
    image: postgres:17
    environment:
      POSTGRES_DB: umami
      POSTGRES_PASSWORD: \${UMAMI_DB_PASSWORD}
volumes:
  data:
`

export const COMPOSE_BAD = COMPOSE_OK.replace('- "3000"', '- "3000/tpc"').replace("- umami-db\n", "- umami-postgres\n")

// A variable used only in an image tag (plain) and one used only in environment (a secret).
export const COMPOSE_SPLIT = `services:
  web:
    image: nginx:\${TAG}
    environment:
      PW: \${PW}
`

// Every environment shape (indentless sequence, flow map, block map, list) plus one variable also used in an image.
export const COMPOSE_SHAPES = `services:
  db:
    image: postgres:17
    environment:
    - DB_PASSWORD=\${DB_PASSWORD}
  cache:
    image: valkey:8
    environment: { CACHE_PW: \${CACHE_PW} }
  web:
    image: nginx:\${TAG}
    environment:
      TAG: \${TAG}
      PW: \${PW}
  worker:
    image: worker:1
    environment:
      - WORKER_PW=\${WORKER_PW}
`
