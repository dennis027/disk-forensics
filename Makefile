.PHONY: env up down logs test test-engine test-backend fixtures demo-build demo ps

env:            ## create .env with random secrets
	@test -f .env || python3 scripts/make_env.py > .env && echo ".env ready"

up: env         ## build and start the platform
	docker compose up -d --build

down:
	docker compose down

ps:
	docker compose ps

logs:
	docker compose logs -f --tail=100 api worker-forensic worker-ingest

test: test-engine test-backend

test-engine:    ## engine tests against ground-truth fixture images
	docker run --rm -v "$$PWD/engine:/src:ro" -w /src -e PYTHONPATH=/src dfir-backend:latest python -m pytest -q -p no:cacheprovider tests

test-backend:   ## API/pipeline tests against a throwaway Postgres
	docker compose -f docker-compose.test.yml run --rm tests

fixtures:       ## rebuild engine test fixtures (needs FUSE)
	docker build -t dfir-imgbuilder tools/imgbuilder
	docker run --rm --device /dev/fuse --cap-add SYS_ADMIN --security-opt apparmor:unconfined \
	  -e HOST_UID=$$(id -u) -e HOST_GID=$$(id -g) -v "$$PWD":/work dfir-imgbuilder tools/imgbuilder/build_fixtures.py engine/tests/fixtures

demo-build:     ## rebuild the synthetic DFIR-2026-001 evidence (needs FUSE)
	docker build -t dfir-imgbuilder tools/imgbuilder
	docker run --rm --device /dev/fuse --cap-add SYS_ADMIN --security-opt apparmor:unconfined \
	  -e HOST_UID=$$(id -u) -e HOST_GID=$$(id -g) -v "$$PWD":/work dfir-imgbuilder demo/builder/build_demo.py demo

demo:           ## load the demo case into a running platform
	docker compose exec api python manage.py load_demo
