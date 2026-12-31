FROM composer:2@sha256:e9b7acaf51666397cca0df2e570b7e1bf01a3bb8154737244025b6e215baaa0e AS composer
FROM ghcr.io/librecodecoop/suitecrm-docker/suite-crm@sha256:80d9b22186d9b4a5f304c57af3c6eaaeff150b20f5d86be74ca3deb1ba4d9920
USER root
COPY --from=composer /usr/bin/composer /usr/local/bin/composer
# The upstream lock requires both messenger transports; the base image lacks them.
RUN apt-get update && apt-get install -y --no-install-recommends librabbitmq-dev && pecl install amqp-2.2.0 redis-6.3.0 && docker-php-ext-enable amqp redis && rm -rf /var/lib/apt/lists/*
