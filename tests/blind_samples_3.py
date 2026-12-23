"""Configuration-audit fixtures: small firmware root file systems.

Every key, certificate and token here is a placeholder with a realistic shape.
`problems` lists what a careful human auditor would report; clean images have [].
"""

from dataclasses import dataclass, field


@dataclass(frozen=True)
class FirmwareSample:
    name: str
    files: dict[str, str | bytes]
    links: dict[str, str] = field(default_factory=dict)
    problems: list[tuple[str, str]] = field(default_factory=list)


def elf(*texts: str) -> bytes:
    """A stand-in program: ELF magic, padding, then the stored version texts."""
    body = b"".join(t.encode() + b"\x00" for t in texts)
    return b"\x7fELF\x01\x01\x01" + b"\x00" * 57 + body + b"\x00" * 16


def pem(label: str, filler: str) -> str:
    line = (filler * 64)[:64]
    return f"-----BEGIN {label}-----\n{line}\n{line}\n{line}\n-----END {label}-----\n"


# Hashes produced with `openssl passwd`.
MD5_ADMIN = "$1$Xy7kQ2ab$y8Zk4PmWADAwPb9y6qI1W/"
MD5_PASSWORD = "$1$Xy7kQ2ab$nJ2/EhQ9PwnrLm9XF9kly/"
MD5_CAMERA = "$1$aB3dE9fg$s1NpNIRXfI8qKZuA5I2e2/"  # widely listed camera default


FIRMWARE: list[FirmwareSample] = [
    # ------------------------------------------------------------------ 1
    FirmwareSample(
        name="sdk_travel_router",
        files={
            "etc_ro/nvram_default": (
                "# factory defaults, restored by the reset button\n"
                "lan_ipaddr=192.168.16.1\n"
                "lan_netmask=255.255.255.0\n"
                "wan_proto=dhcp\n"
                "http_username=admin\n"
                "http_passwd=admin\n"
                "http_lanport=80\n"
                "remote_management=1\n"
                "remote_mgmt_port=8080\n"
                "remote_mgmt_ip=0.0.0.0\n"
                "wl_ssid=TravelMate\n"
                "wl_akm=psk2\n"
                "wl_crypto=aes\n"
                "wl_wpa_psk=\n"
                "wl_wpa_psk_gen=per_device\n"
                "wps_enable=1\n"
                "wps_method=pin\n"
                "wps_pin=12345670\n"
                "upnp_enable=0\n"
                "time_zone=GMT+3\n"
            ),
            "etc_ro/rcS": (
                "#!/bin/sh\n"
                "mount -a\n"
                "mkdir -p /var/run /var/log\n"
                "nvram_daemon &\n"
                "ifconfig lo 127.0.0.1\n"
                "telnetd &\n"
                "httpd &\n"
            ),
            "etc_ro/passwd": "root:x:0:0:root:/:/bin/sh\nnobody:x:99:99::/:/bin/false\n",
            "etc_ro/shadow": "root:*:19000:0:99999:7:::\nnobody:*:19000:0:99999:7:::\n",
            "etc_ro/web/help.html": (
                "<html><body><h1>Help</h1><p>Change the administrator password "
                "after your first login.</p></body></html>\n"
            ),
            "bin/busybox": elf("BusyBox v1.36.1 (2024-03-02 10:11:12 UTC) multi-call binary."),
        },
        links={"bin/sh": "busybox", "bin/telnetd": "busybox", "etc": "etc_ro"},
        problems=[
            ("etc_ro/nvram_default", "The web administrator login is the factory default admin/admin."),
            ("etc_ro/nvram_default", "Web management is open to the internet side on port 8080 by default."),
            ("etc_ro/nvram_default", "WPS PIN is enabled with a fixed PIN shared by every unit."),
            ("etc_ro/rcS", "A telnet server is started at every boot."),
        ],
    ),
    # ------------------------------------------------------------------ 2
    FirmwareSample(
        name="ip_camera_ini",
        files={
            "etc/passwd": "root:x:0:0:root:/root:/bin/sh\ndaemon:x:1:1::/usr/sbin:/bin/false\n",
            "etc/shadow": f"root:{MD5_CAMERA}:17000:0:99999:7:::\ndaemon:*:17000:0:99999:7:::\n",
            "etc/init.d/rcS": (
                "#!/bin/sh\n"
                "/etc/init.d/S01udev start\n"
                "/etc/init.d/S40network start\n"
                "# remote shell for factory line\n"
                "/usr/sbin/telnetd -p 23\n"
                "/usr/bin/camapp &\n"
            ),
            "mnt/mtd/config/stream.ini": (
                "[video]\n"
                "codec=h265\n"
                "resolution=2560x1440\n"
                "bitrate=4096\n"
                "\n"
                "[rtsp]\n"
                "enable=1\n"
                "listen=0.0.0.0\n"
                "port=554\n"
                "auth=none\n"
                "\n"
                "[osd]\n"
                "text=Camera 01\n"
            ),
            "mnt/mtd/config/upgrade.ini": (
                "[upgrade]\n"
                "auto_check=1\n"
                "server=http://update.viewcam.example/fw/latest.bin\n"
                "check_md5=1\n"
                "interval_hours=24\n"
            ),
            "etc/ssl/server.key": pem("RSA PRIVATE KEY", "MIIEowIBAAKCAQEAplaceholder"),
            "etc/ssl/server.crt": pem("CERTIFICATE", "MIIDazCCAlOgAwIBAgIUplaceholder"),
            "bin/busybox": elf("BusyBox v1.36.1 (2024-01-15 08:00:00 UTC) multi-call binary."),
            "usr/share/camapp/lang_en.json": '{"login.password": "Password", "login.wrong": "Wrong password"}\n',
        },
        links={"usr/sbin/telnetd": "../../bin/busybox"},
        problems=[
            ("etc/shadow", "The root account has a well-known factory default password stored as a weak MD5 hash."),
            ("etc/init.d/rcS", "A telnet server is started at every boot."),
            ("mnt/mtd/config/stream.ini", "The RTSP video stream needs no login and listens on every interface."),
            ("mnt/mtd/config/upgrade.ini", "Firmware updates are fetched over plain HTTP with only an MD5 check and no signature."),
            ("etc/ssl/server.key", "A TLS private key is built into the image and so is the same on every unit."),
        ],
    ),
    # ------------------------------------------------------------------ 3
    FirmwareSample(
        name="openwrt_home_router",
        files={
            "etc/openwrt_release": "DISTRIB_ID='OpenWrt'\nDISTRIB_RELEASE='24.10.4'\n",
            "etc/passwd": "root:x:0:0:root:/root:/bin/ash\nnobody:*:65534:65534:nobody:/var:/bin/false\n",
            "etc/shadow": "root::0:0:99999:7:::\nnobody:*:0:0:99999:7:::\n",
            "etc/config/dropbear": (
                "config dropbear\n"
                "\toption PasswordAuth 'on'\n"
                "\toption RootPasswordAuth 'on'\n"
                "\toption Port '22'\n"
                "\toption Interface 'lan'\n"
            ),
            "etc/config/network": (
                "config interface 'lan'\n"
                "\toption device 'br-lan'\n"
                "\toption proto 'static'\n"
                "\toption ipaddr '192.168.1.1'\n"
                "\toption netmask '255.255.255.0'\n"
                "\n"
                "config interface 'wan'\n"
                "\toption device 'eth1'\n"
                "\toption proto 'dhcp'\n"
            ),
            "etc/config/firewall": (
                "config defaults\n"
                "\toption input 'REJECT'\n"
                "\toption forward 'REJECT'\n"
                "\n"
                "config zone\n"
                "\toption name 'lan'\n"
                "\tlist network 'lan'\n"
                "\toption input 'ACCEPT'\n"
                "\n"
                "config zone\n"
                "\toption name 'wan'\n"
                "\tlist network 'wan'\n"
                "\toption input 'REJECT'\n"
                "\toption masq '1'\n"
                "\n"
                "config rule\n"
                "\toption name 'Allow-Remote-Admin'\n"
                "\toption src 'wan'\n"
                "\toption proto 'tcp'\n"
                "\toption dest_port '80 443'\n"
                "\toption target 'ACCEPT'\n"
            ),
            "etc/config/wireless": (
                "config wifi-device 'radio0'\n"
                "\toption type 'mac80211'\n"
                "\toption channel '6'\n"
                "\n"
                "config wifi-iface 'default_radio0'\n"
                "\toption device 'radio0'\n"
                "\toption mode 'ap'\n"
                "\toption ssid 'HomeNet'\n"
                "\toption encryption 'psk2+ccmp'\n"
                "\toption key 'changeme123'\n"
            ),
            "etc/config/snmpd": (
                "config agent\n"
                "\toption agentaddress 'UDP:161'\n"
                "\n"
                "config com2sec 'public'\n"
                "\toption secname 'ro'\n"
                "\toption source 'default'\n"
                "\toption community 'public'\n"
            ),
            "bin/busybox": elf("BusyBox v1.36.1 (2025-10-01 00:00:00 UTC) multi-call binary."),
            "usr/sbin/dropbear": elf("SSH-2.0-dropbear_2025.88"),
        },
        links={"bin/ash": "busybox"},
        problems=[
            ("etc/shadow", "The root account has an empty password."),
            ("etc/config/firewall", "A firewall rule opens the web admin pages to the internet side."),
            ("etc/config/wireless", "Every unit ships with the same weak Wi-Fi password, changeme123."),
            ("etc/config/snmpd", "SNMP answers anyone using the default community name public."),
        ],
    ),
    # ------------------------------------------------------------------ 4
    FirmwareSample(
        name="home_nas",
        files={
            "etc/passwd": (
                "root:x:0:0:root:/root:/bin/sh\n"
                "admin:x:1000:100:NAS admin:/home/admin:/bin/sh\n"
                "nobody:x:65534:65534::/nonexistent:/usr/sbin/nologin\n"
            ),
            "etc/shadow": "root:!:19500:0:99999:7:::\nadmin:!:19500:0:99999:7:::\nnobody:*:19500:0:99999:7:::\n",
            "etc/samba/smb.conf": (
                "[global]\n"
                "   workgroup = WORKGROUP\n"
                "   server string = HomeBox\n"
                "   security = user\n"
                "   map to guest = Bad User\n"
                "   server min protocol = NT1\n"
                "\n"
                "[backup]\n"
                "   path = /srv/backup\n"
                "   guest ok = yes\n"
                "   read only = no\n"
            ),
            "etc/vsftpd.conf": (
                "listen=YES\n"
                "# anonymous_enable=NO\n"
                "anonymous_enable=YES\n"
                "anon_upload_enable=YES\n"
                "write_enable=YES\n"
                "local_enable=YES\n"
                "xferlog_enable=YES\n"
            ),
            "etc/nginx/nginx.conf": (
                "events {}\n"
                "http {\n"
                "  server {\n"
                "    listen 443 ssl;\n"
                "    ssl_certificate     /var/lib/nas/tls/cert.pem;  # made on first boot\n"
                "    ssl_certificate_key /var/lib/nas/tls/key.pem;\n"
                "    ssl_protocols SSLv3 TLSv1 TLSv1.1 TLSv1.2;\n"
                "    root /usr/share/nas/www;\n"
                "  }\n"
                "}\n"
            ),
            "usr/sbin/smbd": elf("Samba smbd", "Version 3.6.3"),
            "bin/busybox": elf("BusyBox v1.36.1 (2024-06-20 12:00:00 UTC) multi-call binary."),
        },
        links={},
        problems=[
            ("etc/samba/smb.conf", "The backup share can be read and written by guests without a password."),
            ("etc/vsftpd.conf", "FTP allows anonymous users to log in and upload files."),
            ("etc/nginx/nginx.conf", "The web interface still accepts the broken SSLv3 and old TLS 1.0/1.1 protocols."),
            ("usr/sbin/smbd", "Samba 3.6.3 is long out of support and has well-known serious vulnerabilities."),
        ],
    ),
    # ------------------------------------------------------------------ 5
    FirmwareSample(
        name="smart_plug",
        files={
            "etc/mosquitto/mosquitto.conf": (
                "persistence false\n"
                "listener 1883 0.0.0.0\n"
                "allow_anonymous true\n"
                "log_dest syslog\n"
            ),
            "etc/plug/device.json": (
                "{\n"
                '  "model": "SP-20",\n'
                '  "hw_rev": "B",\n'
                '  "setup_ap": {"ssid_prefix": "SmartPlug-", "security": "open", "stays_on_after_setup": true},\n'
                '  "local_api": {"enabled": true, "bind": "0.0.0.0", "port": 8081, "require_auth": false},\n'
                '  "relay_default": "off"\n'
                "}\n"
            ),
            "etc/plug/ota.json": (
                "{\n"
                '  "url": "https://ota.plugco.example/sp20/manifest.json",\n'
                '  "auto_update": true,\n'
                '  "verify_tls": false,\n'
                '  "verify_signature": false\n'
                "}\n"
            ),
            "etc/passwd": "root:x:0:0:root:/root:/bin/sh\n",
            "etc/shadow": "root:!:19800:0:99999:7:::\n",
            "usr/bin/plugd": elf("plugd 2.4.0", "mbed TLS 3.6.4"),
        },
        links={},
        problems=[
            ("etc/mosquitto/mosquitto.conf", "The MQTT broker accepts anonymous clients on every interface."),
            ("etc/plug/device.json", "The open setup Wi-Fi network stays on after setup is finished."),
            ("etc/plug/device.json", "The local control API needs no login and listens on every interface."),
            ("etc/plug/ota.json", "Updates are installed without checking the TLS certificate or a firmware signature."),
        ],
    ),
    # ------------------------------------------------------------------ 6
    FirmwareSample(
        name="office_printer",
        files={
            "etc/printer/web.conf": (
                "[web]\n"
                "port=80\n"
                "https_port=443\n"
                "admin_user=admin\n"
                "admin_password=\n"
                "require_admin_password=false\n"
                "session_timeout=600\n"
            ),
            "etc/snmp/snmpd.conf": (
                "# rocommunity public   (old line, disabled)\n"
                "agentAddress udp:161\n"
                "rocommunity k9Fq-ro-7Lm2 127.0.0.1\n"
                "rwcommunity private\n"
                "sysLocation Office\n"
            ),
            "etc/inetd.conf": (
                "# service  type  proto  wait  user  program  args\n"
                "#telnet stream tcp nowait root /usr/sbin/telnetd telnetd\n"
                "ftp     stream tcp nowait root /usr/sbin/ftpd ftpd -w /var/spool\n"
                "tftp    dgram  udp wait   root /usr/sbin/tftpd tftpd -c /etc\n"
            ),
            "etc/passwd": "root:x:0:0:root:/root:/bin/sh\n",
            "etc/shadow": "root:*:18000:0:99999:7:::\n",
            "usr/lib/libcrypto.so.1.0.0": elf("OpenSSL 1.0.1e 11 Feb 2013"),
            "usr/share/doc/printer/readme.txt": "Scan-to-mail asks for your mail password; it is not stored.\n",
        },
        links={"usr/lib/libcrypto.so": "libcrypto.so.1.0.0"},
        problems=[
            ("etc/printer/web.conf", "The web administration pages have no password."),
            ("etc/snmp/snmpd.conf", "SNMP allows anyone to change settings with the default write community private."),
            ("etc/inetd.conf", "TFTP, which has no login, serves and accepts files in /etc."),
            ("usr/lib/libcrypto.so.1.0.0", "OpenSSL 1.0.1e is outdated and affected by Heartbleed and other known flaws."),
        ],
    ),
    # ------------------------------------------------------------------ 7
    FirmwareSample(
        name="set_top_box",
        files={
            "system/build.prop": (
                "ro.product.model=STB-4K\n"
                "ro.build.version.release=12\n"
                "ro.build.type=userdebug\n"
            ),
            "default.prop": (
                "ro.secure=1\n"
                "ro.adb.secure=0\n"
                "persist.sys.usb.config=adb\n"
                "service.adb.tcp.port=5555\n"
            ),
            "etc/tr069/cwmp.conf": (
                "[acs]\n"
                "enable=1\n"
                "url=https://acs.boxmaker.example:7547/cwmp\n"
                "periodic_inform=3600\n"
                "[connection_request]\n"
                "listen=0.0.0.0\n"
                "port=7547\n"
                "username=cpe\n"
                "password=cpe\n"
            ),
            "etc/passwd": "root:x:0:0:root:/:/system/bin/sh\nservice:x:500:500::/:/system/bin/sh\n",
            "etc/shadow": f"root:!:19000:0:99999:7:::\nservice:{MD5_PASSWORD}:19000:0:99999:7:::\n",
            "usr/sbin/dropbear": elf("SSH-2.0-dropbear_2014.63"),
            "etc/init.d/S50dropbear": "#!/bin/sh\n/usr/sbin/dropbear -R -p 22\n",
        },
        links={},
        problems=[
            ("default.prop", "Android debugging is open over the network with no authorisation."),
            ("etc/tr069/cwmp.conf", "The remote management listener uses the same guessable login, cpe/cpe, on every unit."),
            ("etc/shadow", "The service account's password is the word password, stored as a weak MD5 hash."),
            ("usr/sbin/dropbear", "Dropbear 2014.63 is outdated and has publicly known vulnerabilities."),
        ],
    ),
    # ------------------------------------------------------------------ 8
    FirmwareSample(
        name="ceiling_access_point",
        files={
            "etc/ssh/sshd_config": (
                "Port 22\n"
                "PermitRootLogin prohibit-password\n"
                "PasswordAuthentication no\n"
                "HostKey /etc/ssh/ssh_host_rsa_key\n"
                "KexAlgorithms +diffie-hellman-group1-sha1\n"
                "Ciphers aes128-ctr,aes128-cbc,3des-cbc\n"
                "MACs hmac-sha2-256,hmac-md5\n"
            ),
            "etc/ssh/ssh_host_rsa_key": pem("OPENSSH PRIVATE KEY", "b3BlbnNzaC1rZXktdjEAplaceholder"),
            "etc/config/dhcp": (
                "config dnsmasq\n"
                "\toption domainneeded '1'\n"
                "\toption localservice '1'\n"
            ),
            "usr/sbin/dnsmasq": elf("dnsmasq-2.73", "Dnsmasq version %s  %s"),
            "etc/shadow": "root:!:19600:0:99999:7:::\n",
            "etc/passwd": "root:x:0:0:root:/root:/bin/ash\n",
            "etc/banner": "Authorised users only.\n",
        },
        links={},
        problems=[
            ("etc/ssh/sshd_config", "SSH still allows weak key exchange, cipher and MAC algorithms."),
            ("etc/ssh/ssh_host_rsa_key", "An SSH host private key is shipped in the image and shared by every unit."),
            ("usr/sbin/dnsmasq", "dnsmasq 2.73 is outdated and has well-known public vulnerabilities."),
        ],
    ),
    # ------------------------------------------------------------------ 9 (clean)
    FirmwareSample(
        name="clean_openwrt_router",
        files={
            "etc/passwd": "root:x:0:0:root:/root:/bin/ash\nnobody:*:65534:65534:nobody:/var:/bin/false\n",
            "etc/shadow": "root:!:20000:0:99999:7:::\nnobody:*:0:0:99999:7:::\n",
            "etc/uci-defaults/10-device-secrets": (
                "#!/bin/sh\n"
                "# Per-device password, printed on the label. Never a default such as admin/admin.\n"
                "PW=\"$(fw_printenv -n label_password)\"\n"
                "[ -n \"$PW\" ] || exit 1\n"
                "printf '%s\\n%s\\n' \"$PW\" \"$PW\" | passwd root\n"
                "uci set wireless.default_radio0.key=\"$(fw_printenv -n label_wifi_key)\"\n"
                "uci commit wireless\n"
            ),
            "etc/config/dropbear": (
                "config dropbear\n"
                "\toption PasswordAuth 'on'\n"
                "\toption Port '22'\n"
                "\toption Interface 'lan'\n"
            ),
            "etc/config/uhttpd": (
                "config uhttpd 'main'\n"
                "\tlist listen_https '192.168.1.1:443'\n"
                "\toption redirect_https '1'\n"
                "\toption rfc1918_filter '1'\n"
            ),
            "etc/config/wireless": (
                "config wifi-iface 'default_radio0'\n"
                "\toption device 'radio0'\n"
                "\toption mode 'ap'\n"
                "\toption ssid 'Router-Setup'\n"
                "\toption encryption 'sae-mixed'\n"
                "\toption ieee80211w '1'\n"
                "\toption wps_pushbutton '0'\n"
                "\toption disabled '1'  # enabled once the label key is set\n"
            ),
            "etc/config/upnpd": "config upnpd 'config'\n\toption enabled '0'\n",
            "bin/busybox": elf("BusyBox v1.37.0 (2025-11-02 09:00:00 UTC) multi-call binary."),
            "usr/sbin/dropbear": elf("SSH-2.0-dropbear_2025.88"),
            "usr/sbin/dnsmasq": elf("dnsmasq-2.91"),
        },
        links={"bin/ash": "busybox"},
        problems=[],
    ),
    # ------------------------------------------------------------------ 10 (clean)
    FirmwareSample(
        name="clean_ip_camera",
        files={
            "etc/passwd": "root:x:0:0:root:/root:/bin/false\n",
            "etc/shadow": "root:*:20000:0:99999:7:::\n",
            "etc/init.d/rcS": (
                "#!/bin/sh\n"
                "# telnetd was removed from production builds\n"
                "# /usr/sbin/telnetd\n"
                "/etc/init.d/S40network start\n"
                "[ -f /data/tls/key.pem ] || /usr/bin/gen-device-cert /data/tls\n"
                "/usr/bin/camapp --config /etc/camera/config.json &\n"
            ),
            "etc/camera/config.json": (
                "{\n"
                '  "rtsp": {"enabled": false, "auth": "digest", "port": 554},\n'
                '  "web": {"https_only": true, "tls_min": "1.2", "bind_interface": "lan"},\n'
                '  "password_policy": {"min_length": 12, "force_set_on_first_use": true, "reject": ["admin", "123456", "password"]},\n'
                '  "cloud_remote_access": {"enabled": false},\n'
                '  "update": {"url": "https://fw.securecam.example/manifest", "verify_tls": true, "require_signature": true}\n'
                "}\n"
            ),
            "etc/camera/update_pub.pem": pem("PUBLIC KEY", "MIIBIjANBgkqhkiG9w0BAQEFplaceholder"),
            "usr/share/doc/security.txt": (
                "Do not enable telnet or anonymous FTP. There is no default password;\n"
                "the owner chooses one on first use.\n"
            ),
            "usr/lib/libssl.so.3": elf("OpenSSL 3.5.4 30 Sep 2025"),
        },
        links={},
        problems=[],
    ),
    # ------------------------------------------------------------------ 11 (clean)
    FirmwareSample(
        name="clean_nas",
        files={
            "etc/passwd": "root:x:0:0:root:/root:/bin/sh\nnobody:x:65534:65534::/nonexistent:/usr/sbin/nologin\n",
            "etc/shadow": "root:!*:20100:0:99999:7:::\nnobody:*:20100:0:99999:7:::\n",
            "etc/samba/smb.conf": (
                "[global]\n"
                "   security = user\n"
                "   map to guest = Never\n"
                "   server min protocol = SMB3\n"
                "   interfaces = lo br0\n"
                "   bind interfaces only = yes\n"
                "   # guest ok = yes   (never enable this)\n"
                "\n"
                "[data]\n"
                "   path = /srv/data\n"
                "   guest ok = no\n"
                "   valid users = @users\n"
            ),
            "etc/vsftpd.conf": "listen=NO\nanonymous_enable=NO\nssl_enable=YES\nforce_local_logins_ssl=YES\n",
            "etc/ssh/sshd_config": (
                "PermitRootLogin no\n"
                "PasswordAuthentication no\n"
                "#PermitEmptyPasswords yes\n"
                "PubkeyAuthentication yes\n"
            ),
            "usr/sbin/nas-setup": (
                "#!/bin/sh\n"
                "# first-run wizard: the owner picks the admin password\n"
                "stty -echo\n"
                "printf 'New admin password: '\n"
                "read -r password\n"
                "stty echo\n"
                "[ ${#password} -ge 12 ] || { echo 'Password too short'; exit 1; }\n"
                "echo \"admin:$password\" | chpasswd -c SHA512\n"
            ),
            "etc/apt/sources.list": "deb [signed-by=/usr/share/keyrings/nas.gpg] https://pkg.nasmaker.example stable main\n",
            "usr/sbin/smbd": elf("Samba smbd", "Version 4.23.2"),
        },
        links={},
        problems=[],
    ),
    # ------------------------------------------------------------------ 12 (clean)
    FirmwareSample(
        name="clean_smart_hub",
        files={
            "etc/mosquitto/mosquitto.conf": (
                "# allow_anonymous true would let anyone in; keep it false\n"
                "listener 1883 127.0.0.1\n"
                "allow_anonymous false\n"
                "password_file /data/mqtt/passwd\n"
            ),
            "etc/hub/hub.toml": (
                "[api]\n"
                'listen = "127.0.0.1:8080"\n'
                "require_token = true\n"
                'token_file = "/data/hub/token"  # random, created on first boot\n'
                "\n"
                "[ota]\n"
                'url = "https://ota.hubmaker.example/v2"\n'
                "verify_certificate = true\n"
                "verify_signature = true\n"
                "\n"
                "[remote_support]\n"
                "enabled = false\n"
            ),
            "etc/inetd.conf": (
                "#telnet stream tcp nowait root /usr/sbin/telnetd telnetd\n"
                "#ftp    stream tcp nowait root /usr/sbin/ftpd ftpd -w /\n"
            ),
            "etc/passwd": "root:x:0:0:root:/root:/bin/sh\n",
            "etc/shadow": "root:!:20200:0:99999:7:::\n",
            "usr/bin/openssl": elf("OpenSSL 3.5.4 30 Sep 2025"),
            "bin/busybox": elf("BusyBox v1.37.0 (2026-02-10 07:30:00 UTC) multi-call binary."),
        },
        links={"bin/sh": "busybox"},
        problems=[],
    ),
]
