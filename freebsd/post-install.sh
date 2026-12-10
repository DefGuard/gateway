#!/bin/sh
CONFIG=/usr/local/etc/defguard/gateway.toml
OLD_CONFIG=/etc/defguard/gateway.toml

if [ ! -f "${CONFIG}" ]; then
	if [ -f "${OLD_CONFIG}" ]; then
		cp "${OLD_CONFIG}" "${CONFIG}"
	else
		cp "${CONFIG}.sample" "${CONFIG}"
	fi
fi
