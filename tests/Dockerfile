ARG PHP_VERSION=8.4
ARG PHP_IMAGE=php:${PHP_VERSION}-cli
FROM composer:2@sha256:e9b7acaf51666397cca0df2e570b7e1bf01a3bb8154737244025b6e215baaa0e AS composer
FROM ${PHP_IMAGE}

RUN apt-get update \
    && apt-get install -y --no-install-recommends libgmp-dev libldap-dev procps rrdtool unzip \
    && docker-php-ext-configure ldap --with-libdir=lib/$(dpkg-architecture -qDEB_HOST_MULTIARCH) \
    && docker-php-ext-install -j2 gmp ldap pcntl sockets \
    && rm -rf /var/lib/apt/lists/*

# Some PHP CLI images bundle mbstring, while others require a separate build.
RUN if ! php --ri mbstring >/dev/null; then \
        apt-get update && apt-get install -y --no-install-recommends libonig-dev \
        && docker-php-ext-install -j2 mbstring && rm -rf /var/lib/apt/lists/*; \
    fi

COPY --from=composer /usr/bin/composer /usr/local/bin/composer
WORKDIR /app
COPY composer.json composer.lock ./
RUN composer install --no-dev --no-interaction --prefer-dist --no-plugins --no-scripts
COPY include/global.php include/
COPY lib/ lib/
COPY src/ src/
COPY rrdtool-proxy.php ./
COPY tests/*.php tests/

USER www-data
CMD ["sh", "-ec", "rrdtool --version >/dev/null && exec php tests/run.php"]
