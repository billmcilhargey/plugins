{% if not helpers.empty('OPNsense.DynDNS.general.enabled') %}
dyndns_opn_setup="/usr/local/opnsense/scripts/dyndns/setup.sh"
dyndns_opn_enable="YES"
dyndns_opn_defer="YES"
{% else %}
dyndns_opn_enable="NO"
{% endif %}
