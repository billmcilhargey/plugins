#!/bin/sh

for CONF in /usr/local/etc/dyndns.json; do
	chmod 0600 ${CONF}
done
