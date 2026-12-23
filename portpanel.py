"""Deterministic read-only physical port inventory for the entirely virtual WireCanvas.

No network libraries, sockets, discovery or external system access.
The color represents conclusions from the saved virtual topology, not real link LEDs.
"""
from __future__ import annotations
from collections import defaultdict
from engine import normalize, port_mode, speed_mbps


def medium_ok(link_medium, a, b):
    return a.get('medium', 'copper') == b.get('medium', 'copper') == link_medium


def port_panel(config, node_id):
    c = normalize(config)
    nodes = {str(n.get('id')): n for n in c['nodes']}
    node = nodes.get(str(node_id))
    if not node:
        raise ValueError('Dispositivo inesistente')
    links_by_port = defaultdict(list)
    for link in c['links']:
        for end in ('a', 'b'):
            links_by_port[(str(link.get(end)), str(link.get(end + '_port', '')))].append(link)
    defined_vlan_ids = {int(v['id']) for v in c['vlans']}
    out = []
    poe_total = 0.0
    for number, p in node.get('ports', {}).items():
        number = str(number)
        attached = links_by_port.get((str(node_id), number), [])
        flags = []
        status = 'free'
        peer = None
        lnk = None
        if not node.get('enabled', True) or not p.get('enabled', True):
            status = 'down'
            flags.append('Apparato o porta disabilitati')
        elif len(attached) > 1:
            status = 'error'
            flags.append('Porta assegnata a più collegamenti')
        elif attached:
            lnk = attached[0]
            other_end = 'b' if str(lnk.get('a')) == str(node_id) else 'a'
            peer_node = nodes.get(str(lnk.get(other_end)))
            peer_port = str(lnk.get(other_end + '_port', ''))
            other = peer_node.get('ports', {}).get(peer_port) if peer_node else None
            peer = {'node_id': str(lnk.get(other_end)), 'node': peer_node.get('name', '') if peer_node else 'Sconosciuto', 'port': peer_port}
            if not lnk.get('enabled', True):
                status = 'down';flags.append('Cavo virtuale disabilitato')
            elif not peer_node or not other:
                status = 'error';flags.append('Porta remota inesistente')
            elif not peer_node.get('enabled', True) or not other.get('enabled', True):
                status = 'down';flags.append('Apparato o porta remota disabilitati')
            elif not medium_ok(lnk.get('type', 'copper'), p, other):
                status = 'error';flags.append('Mezzo fisico incompatibile con il link')
            elif speed_mbps(p.get('speed')) < speed_mbps(lnk.get('speed')) or speed_mbps(other.get('speed')) < speed_mbps(lnk.get('speed')):
                status = 'error';flags.append('Velocità configurata oltre le capacità delle porte')
            else:
                status = 'up'
                local = {v for v in defined_vlan_ids if port_mode(p, v)}
                remote = {v for v in defined_vlan_ids if port_mode(other, v)}
                common = {v for v in local & remote if port_mode(p, v) == port_mode(other, v)}
                if peer_node.get('kind') != 'isp' and node.get('kind') != 'isp' and not common:
                    status = 'warning';flags.append('Nessuna VLAN con tagging coerente ai due estremi')
                elif peer_node.get('kind') != 'isp' and node.get('kind') != 'isp' and (local - common or remote - common):
                    status = 'warning';flags.append('Alcune VLAN non transitano su entrambi gli estremi')
        # PoE is declarative, not a physical electrical model.
        poe_mode = str(p.get('poe_mode', 'off'))
        if poe_mode == 'on' and status in ('up', 'warning'):
            poe_total += max(0, float(p.get('poe_power_w', 0) or 0))
        out.append({'name':number, 'medium':p.get('medium', 'copper'), 'speed':p.get('speed', '1G'),
                    'enabled':bool(p.get('enabled', True)), 'status':status, 'warnings':flags,
                    'peer':peer, 'link_id':lnk.get('id') if lnk else None,
                    'mode':p.get('mode', 'access'), 'pvid':p.get('pvid', 1),
                    'tagged':p.get('tagged', []), 'dhcp_trusted':bool(p.get('dhcp_trusted', False)),
                    'poe_mode':poe_mode, 'poe_power_w':float(p.get('poe_power_w', 0) or 0)})
    def sort_key(x):
        import re
        return [int(t) if t.isdigit() else t.lower() for t in re.split(r'(\d+)', x['name'])]
    out.sort(key=sort_key)
    budget = max(0, float(node.get('poe_budget_w', 0) or 0))
    return {'node_id':str(node_id), 'node_name':node.get('name', str(node_id)), 'kind':node.get('kind'),
            'ports':out,'counts':{x:sum(p['status'] == x for p in out) for x in ('up', 'free', 'down', 'warning', 'error')},
            'poe':{'budget_w':budget, 'configured_draw_w':round(poe_total,2),
                   'over_budget':bool(budget and poe_total > budget),
                   'note':'Potenza dichiarata, nessun modello elettrico reale. Budget 0 = non configurato.'}}
