#!/bin/sh

for CONF in /usr/local/etc/ddclient.conf; do
	chmod 0600 ${CONF}
done
