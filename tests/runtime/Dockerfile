FROM composer:2@sha256:5b2137f112f939a92788ceb5e55f54859d9dbf467a44037cf7760bdda949f365 AS composer
FROM ghcr.io/librecodecoop/suitecrm-docker/suite-crm@sha256:65ad7a9d44d2c5ecec722f82efefdbc5dd551b7ed3fab09670b9e357c5b079b9
USER root
COPY --from=composer /usr/bin/composer /usr/local/bin/composer
# The upstream lock requires both messenger transports; the base image lacks them.
RUN apt-get update && apt-get install -y --no-install-recommends librabbitmq-dev && pecl install amqp-2.2.0 redis-6.3.0 && docker-php-ext-enable amqp redis && rm -rf /var/lib/apt/lists/*
