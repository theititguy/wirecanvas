from engine import normalize

def lab():
    # Deliberately small, artificial topology for exercising simulation logic.
    vlans=[(173,'Link',11),(284,'Clients',22),(395,'Services',33),(406,'Wireless',44)]
    nodes=[
        dict(id='router',name='Router',kind='router',vlan=173,ip='10.231.11.1'),
        dict(id='core',name='Switch',kind='switch',vlan=173,ip='dhcp'),
        dict(id='pc',name='Client',kind='client',vlan=284,ip='dhcp'),
        dict(id='web',name='Example HTTP server',kind='server',vlan=395,ip='10.231.33.9',services_tcp=[443]),
        dict(id='ap',name='Access point',kind='ap',vlan=173,ip='dhcp'),
        dict(id='wifi',name='Wireless client',kind='wifi_client',vlan=406,ip='dhcp',ssid='EXAMPLE-WIFI'),
        dict(id='provider',name='ISP dimostrativo',kind='isp',vlan=173,ip='',wan_mode='static',public_ip='203.0.113.2',wan_gateway='203.0.113.1',priority=1,service_up=True),
    ]
    def connect(id,a,b,ap,bp,vlans,medium='copper',speed='1G'):
        return dict(id=id,a=a,b=b,a_port=ap,b_port=bp,vlans=vlans,type=medium,speed=speed,enabled=True)
    links=[
        connect('uplink','router','core','lan','uplink',[173,284,395,406],'fiber'),
        connect('client-link','core','pc','client','eth0',[284]),
        connect('web-link','core','web','service','eth0',[395]),
        connect('ap-link','core','ap','ap','eth0',[173,406]),
        connect('radio','ap','wifi','radio1','wlan0',[406],'wifi','300M'),
        connect('wan-link','router','provider','wan','uplink1',[173],'fiber'),
    ]
    return dict(version=4,wan=True,nat=True,nodes=nodes,links=links,
        vlans=[dict(id=v,name=n,cidr=f'10.231.{o}.0/24',gateway=f'10.231.{o}.1') for v,n,o in vlans],
        pools=[dict(id=f'pool-{v}',vlan=v,start=f'10.231.{o}.100',end=f'10.231.{o}.199',server='router',relay='' if v==173 else 'router',used=0,enabled=True) for v,n,o in vlans],
        rules=[dict(id='wifi-internet',name='Wireless Internet',src_vlan=406,dst_vlan='internet',protocol='any',port='*',action='allow',enabled=True)],
        ssids=[dict(id='wifi-ssid',name='EXAMPLE-WIFI',ap='ap',vlan=406,enabled=True)],forwards=[],isolation=[],notes='Synthetic test fixture.')
