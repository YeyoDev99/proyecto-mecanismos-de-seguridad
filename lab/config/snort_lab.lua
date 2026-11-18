-- Configuración del laboratorio: parte de la configuración por defecto de
-- Snort 3 y la ajusta. Se usa con -c (no con --lua, que espera código Lua).
include '/usr/local/etc/snort/snort.lua'

HOME_NET = '10.10.20.0/24'
EXTERNAL_NET = 'any'

ips = {
  include = '/opt/lab/config/rules/local.rules',
}

alert_json = {
  file = true,
  limit = 0,
  fields = 'timestamp pkt_num proto src_ap dst_ap rule action class priority msg sid gid rev',
}
