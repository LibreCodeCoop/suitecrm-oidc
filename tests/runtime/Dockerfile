FROM ghcr.io/librecodecoop/akaunting-docker-php@sha256:94a478100f5ebb5a79b28a2d377da45ec094ecfe16c8d9cf1a1f788fbb8da44d
USER root
RUN apt-get update && apt-get install -y --no-install-recommends libldap2-dev librabbitmq-dev && docker-php-ext-configure ldap --with-libdir=lib/$(dpkg-architecture -qDEB_HOST_MULTIARCH) && docker-php-ext-install -j2 ldap && pecl install amqp-2.2.0 && docker-php-ext-enable amqp && rm -rf /var/lib/apt/lists/*
