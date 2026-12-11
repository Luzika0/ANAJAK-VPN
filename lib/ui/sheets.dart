import 'package:flutter/material.dart';
import 'package:flutter/services.dart';
import 'package:flutter/services.dart' show rootBundle;
import 'package:url_launcher/url_launcher.dart';
import '../profile.dart';
import '../store.dart';
import '../theme.dart';
import 'widgets.dart';

// ====================================================================== add / edit server
class EditServerSheet extends StatefulWidget {
  final AppStore st; final ServerEntry? entry; final VoidCallback onDone;
  const EditServerSheet(this.st, this.entry, this.onDone, {super.key});
  @override
  State<EditServerSheet> createState() => _EditServerState();
}

class _EditServerState extends State<EditServerSheet> {
  static const types = [Profile.wsT, Profile.xhttpT, Profile.dnsT, Profile.dns2T, Profile.socks5T, Profile.grpcT, Profile.upgradeT, Profile.vayT, Profile.v2T];
  static const families = [[0, 1, 5, 6], [2, 3, 7], [4], [8]];
  static const netLabels = [['WS', 'XHTTP', 'gRPC', 'HTTPUPGRADE'], ['DNS', 'DNS2', 'VDNS']];
  static const v2Protos = ['vless', 'vmess'], v2Nets = ['tcp', 'ws', 'grpc', 'httpupgrade', 'xhttp'];
  int proto = 0, v2net = 0;
  final pubkey = TextEditingController();
  int get family => families.indexWhere((f) => f.contains(type));
  final name = TextEditingController(), address = TextEditingController(), port = TextEditingController(), secret = TextEditingController(),
      path = TextEditingController(), host = TextEditingController(), sni = TextEditingController(), resolver = TextEditingController(),
      proxy = TextEditingController(), payload = TextEditingController();
  int type = 0, sec = 0, dnsRec = 0;
  bool insecure = false, proxyOn = false, customDns = false;
  bool _autoProxy = true, _autoPayload = true, _autoHost = true, _autoSni = true;

  /// TLS + ws / xhttp / grpc / httpupgrade: a domain typed in Host or SNI is copied to the other empty (or auto-filled) field.
  bool get _hostSniActive => sec == 1 && !isDnsLike && !isSocks && (type != 8 || v2net != 0);
  void _hostEdited(String v) {
    _autoHost = false;
    if (_hostSniActive && Profile.isDomain(v) && (sni.text.trim().isEmpty || _autoSni)) { sni.text = v.trim(); _autoSni = true; }
  }
  void _sniEdited(String v) {
    _autoSni = false;
    if (_hostSniActive && Profile.isDomain(v) && (host.text.trim().isEmpty || _autoHost)) { host.text = v.trim(); _autoHost = true; }
  }
  void _fillHostSni() {
    if (!_hostSniActive) return;
    if (host.text.trim().isEmpty && Profile.isDomain(sni.text)) { host.text = sni.text.trim(); _autoHost = true; }
    else if (sni.text.trim().isEmpty && Profile.isDomain(host.text)) { sni.text = host.text.trim(); _autoSni = true; }
  }
  void _initHostSniAuto() { _autoHost = host.text.trim().isEmpty || host.text.trim() == sni.text.trim(); _autoSni = sni.text.trim().isEmpty || sni.text.trim() == host.text.trim(); }
  String? err;

  bool get isDnsLike => type == 2 || type == 3 || type == 7;
  bool get isSocks => type == 4;

  @override
  void initState() {
    super.initState();
    final e = widget.entry;
    if (e != null) {
      final p = e.profile;
      name.text = p.name; address.text = p.address; port.text = '${p.port}'; secret.text = p.secret; path.text = p.path; host.text = p.host;
      pubkey.text = p.pubkey; proto = v2Protos.indexOf(p.proto).clamp(0, 1); v2net = v2Nets.indexOf(p.net).clamp(0, 4);
      sni.text = p.sni; resolver.text = p.resolver; type = types.indexOf(p.type).clamp(0, 8); sec = p.isTls ? 1 : 0;
      dnsRec = p.dnsType == 'dnskey' ? 1 : 0; insecure = p.insecure; customDns = p.resolver.isNotEmpty;
      proxyOn = p.hasProxy; proxy.text = p.proxy; payload.text = p.payload;
      _autoProxy = !p.hasProxy || p.proxy == Profile.autoProxy(p.address);
      _autoPayload = !p.hasProxy || p.payload == Profile.autoPayload(p.address);
      _initHostSniAuto();
    } else { path.text = '/ajk'; port.text = '80'; }
  }

  void _typeChanged(int i) => setState(() {
        type = i;
        if (isDnsLike || isSocks) { sec = 0; proxyOn = false; }
        if (isDnsLike && (port.text == '80' || port.text == '443')) port.text = '53';
        if (isSocks && (port.text == '80' || port.text == '443' || port.text == '53')) port.text = '1080';
        if (!isDnsLike && !isSocks && port.text == '53') port.text = sec == 1 ? '443' : '80';
      });

  void _syncAuto() {
    if (!proxyOn) return;
    if (_autoProxy) proxy.text = Profile.autoProxy(address.text);
    if (_autoPayload) payload.text = Profile.autoPayload(address.text);
  }

  Future<void> _fillFromClipboard() async {
    final d = await Clipboard.getData('text/plain');
    try {
      final p = await Profile.parseAsync((d?.text ?? '').trim());
      setState(() {
        name.text = p.name; address.text = p.address; port.text = '${p.port}'; secret.text = p.secret; path.text = p.path; host.text = p.host;
        sni.text = p.sni; resolver.text = p.resolver; type = types.indexOf(p.type).clamp(0, 8); sec = p.isTls ? 1 : 0;
        dnsRec = p.dnsType == 'dnskey' ? 1 : 0; insecure = p.insecure; customDns = p.resolver.isNotEmpty;
        pubkey.text = p.pubkey; proto = v2Protos.indexOf(p.proto).clamp(0, 1); v2net = v2Nets.indexOf(p.net).clamp(0, 4);
        proxyOn = p.hasProxy; proxy.text = p.proxy; payload.text = p.payload; err = null;
        _autoProxy = !p.hasProxy || p.proxy == Profile.autoProxy(p.address);
        _autoPayload = !p.hasProxy || p.payload == Profile.autoPayload(p.address);
        _initHostSniAuto();
      });
    } catch (e) { setState(() => err = 'No valid ajk:// link in the clipboard'); }
  }

  Profile? _build() {
    final p = Profile();
    p.name = name.text.trim(); p.address = address.text.trim(); p.port = int.tryParse(port.text.trim()) ?? 0;
    p.secret = secret.text; p.type = types[type]; p.security = (isDnsLike || isSocks) ? 'none' : (sec == 1 ? 'tls' : 'none');
    p.path = path.text.trim().isEmpty ? '/ajk' : path.text.trim(); p.host = host.text.trim(); p.sni = sni.text.trim();
    p.proto = v2Protos[proto]; p.net = v2Nets[v2net]; p.pubkey = type == 7 ? pubkey.text.trim() : '';
    p.dnsType = dnsRec == 1 ? 'dnskey' : 'txt'; p.resolver = ((type == 2 || type == 7) && customDns) ? resolver.text.trim() : '';
    p.insecure = p.isTls && insecure;
    if (proxyOn && p.proxyAllowed) { p.proxy = proxy.text.trim(); p.payload = payload.text; }
    final old = widget.entry?.profile;
    if (old != null) { p.hostcdn = old.hostcdn; p.exp = old.exp; p.bind = old.bind; p.lock = old.lock; }
    p.autoFillHostSni();
    if (host.text.trim() != p.host) host.text = p.host;
    if (sni.text.trim() != p.sni) sni.text = p.sni;
    try { p.validate(); setState(() => err = null); return p; }
    catch (e) { setState(() => err = e is FormatException ? e.message : '$e'); return null; }
  }

  @override
  Widget build(BuildContext c) {
    final p = c.pal;
    final isWs = type == 0, tls = sec == 1 && !isDnsLike && !isSocks;
    final hostLabel = type == 2 ? 'Host (delegated zone, e.g. t.example.com)' : type == 3 ? 'Tag (3-16 lowercase letters/digits)' : 'Host header (CDN / fronting)';
    return Column(crossAxisAlignment: CrossAxisAlignment.start, children: [
      sheetTitle(c, widget.entry == null ? 'Add server' : 'Edit server'),
      Field('Name', name, hint: 'AJK'),
      Row(crossAxisAlignment: CrossAxisAlignment.start, children: [
        Expanded(flex: 10, child: Field(isDnsLike ? 'Server IP / resolver' : 'Address', address, hint: 'example.com', type: TextInputType.url, onChanged: (_) => setState(_syncAuto))),
        const SizedBox(width: 10),
        Expanded(flex: 6, child: Field('Port', port, hint: '443', type: TextInputType.number)),
      ]),
      Field(isSocks ? 'Username:password (empty = no login)' : 'Secret', secret),
      Row(crossAxisAlignment: CrossAxisAlignment.start, children: [
        Expanded(child: Padding(padding: const EdgeInsets.only(top: 10), child: Column(crossAxisAlignment: CrossAxisAlignment.start, children: [
          Padding(padding: const EdgeInsets.only(bottom: 4), child: Text('Transport', style: TextStyle(color: p.mut, fontSize: 12))),
          SelectField(items: const ['AJK', 'DNS', 'SOCKS5', 'V2RAY'], sel: family, onChanged: (i) => _typeChanged(families[i][0])),
        ]))),
        if (family < 2) ...[const SizedBox(width: 10), Expanded(child: Padding(padding: const EdgeInsets.only(top: 10), child: Column(crossAxisAlignment: CrossAxisAlignment.start, children: [
          Padding(padding: const EdgeInsets.only(bottom: 4), child: Text('Network', style: TextStyle(color: p.mut, fontSize: 12))),
          SelectField(items: netLabels[family], sel: families[family].indexOf(type), onChanged: (i) => _typeChanged(families[family][i])),
        ])))],
        if (!isDnsLike && !isSocks) ...[const SizedBox(width: 10), Expanded(child: Padding(padding: const EdgeInsets.only(top: 10), child: Column(crossAxisAlignment: CrossAxisAlignment.start, children: [
          Padding(padding: const EdgeInsets.only(bottom: 4), child: Text('Security', style: TextStyle(color: p.mut, fontSize: 12))),
          SelectField(items: const ['None', 'TLS'], sel: sec, onChanged: (i) => setState(() {
            sec = i; if (i == 1) { proxyOn = false; if (port.text == '80') port.text = '443'; _fillHostSni(); } else if (port.text == '443') { port.text = '80'; }
          })),
        ])))],
      ]),
      if (type == 8) Padding(padding: const EdgeInsets.only(top: 10), child: Row(children: [
        Expanded(child: SelectField(items: const ['VLESS', 'VMESS'], sel: proto, onChanged: (i) => setState(() => proto = i))),
        const SizedBox(width: 10),
        Expanded(child: SelectField(items: const ['TCP', 'WS', 'gRPC', 'HTTPUPGRADE', 'XHTTP'], sel: v2net, onChanged: (i) => setState(() => v2net = i))),
      ])),
      if (type == 7) Field('Server public key', pubkey, hint: '64 hex characters'),
      if (isDnsLike) Padding(padding: const EdgeInsets.only(top: 10), child: Column(crossAxisAlignment: CrossAxisAlignment.start, children: [
        Padding(padding: const EdgeInsets.only(bottom: 4), child: Text('DNS record', style: TextStyle(color: p.mut, fontSize: 12))),
        SelectField(items: const ['TXT', 'DNSKEY'], sel: dnsRec, onChanged: (i) => setState(() => dnsRec = i)),
      ])),
      if (type == 2 || type == 7) Padding(padding: const EdgeInsets.only(top: 4), child: Row(crossAxisAlignment: CrossAxisAlignment.end, children: [
        Expanded(child: Field('Custom DNS resolver (host:port)', resolver, hint: '8.8.8.8:53')),
        Padding(padding: const EdgeInsets.only(left: 12, bottom: 6), child: AjkSwitch(value: customDns, onChanged: (v) => setState(() => customDns = v))),
      ])),
      if (!isDnsLike && !isSocks) Field('Path', path, hint: '/ajk'),
      if (!isSocks) Field(hostLabel, host, hint: isDnsLike ? '' : 'CDN / fronting', onChanged: _hostEdited),
      if (tls) Field('TLS server name (SNI)', sni, hint: 'TLS server name', onChanged: _sniEdited),
      if (isWs && sec == 0) RowCard(margin: const EdgeInsets.only(top: 14), child: Row(children: [
        Expanded(child: Text('Proxy', style: TextStyle(color: p.tx, fontSize: 14))),
        AjkSwitch(value: proxyOn, onChanged: (v) => setState(() { proxyOn = v; if (v) { _autoProxy = true; _autoPayload = true; _syncAuto(); } })),
      ])),
      if (isWs && sec == 0 && proxyOn) ...[
        Field('Proxy (host:port)', proxy, hint: 'host:80', onChanged: (_) => _autoProxy = false),
        RowCard(margin: const EdgeInsets.only(top: 10), child: Row(children: [
          Expanded(child: Column(crossAxisAlignment: CrossAxisAlignment.start, children: [
            Text('Custom payload', style: TextStyle(color: p.tx, fontSize: 14)),
            Text(_autoPayload ? 'Off · using the built-in template' : 'On · edit the request template', style: TextStyle(color: p.mut, fontSize: 12)),
          ])),
          AjkSwitch(value: !_autoPayload, onChanged: (custom) => setState(() {
            _autoPayload = !custom;
            if (custom) {
              payload.clear();
            } else {
              _syncAuto();
            }
          })),
        ])),
        if (!_autoPayload) Field('Payload', payload, lines: 6, onChanged: (_) => _autoPayload = false),
      ],
      if (tls) RowCard(margin: const EdgeInsets.only(top: 14), child: Row(children: [
        Expanded(child: Text('Allow self-signed certificate', style: TextStyle(color: p.tx, fontSize: 14))),
        AjkSwitch(value: insecure, onChanged: (v) => setState(() => insecure = v)),
      ])),
      if (err != null) Padding(padding: const EdgeInsets.only(top: 12), child: Text(err!, style: const TextStyle(color: Palette.bad, fontSize: 13))),
      const SizedBox(height: 18),
      Row(children: [
        Expanded(child: GradButton('Fill from clipboard link', _fillFromClipboard, ghost: true)),
        if (widget.entry != null) ...[const SizedBox(width: 10), Expanded(child: GradButton('Copy link', () {
          final x = _build(); if (x == null) return;
          Clipboard.setData(ClipboardData(text: x.toLink(true))); Toaster.show(c, 'Copied to clipboard');
        }, ghost: true))],
      ]),
      const SizedBox(height: 10),
      Row(children: [
        Expanded(child: GradButton('Cancel', () => Navigator.pop(c), ghost: true)),
        const SizedBox(width: 10),
        Expanded(child: GradButton('Save', () {
          final x = _build(); if (x == null) return;
          final st = widget.st;
          if (widget.entry == null) { st.add(x..name = st.uniqueName(x.name), select: false); }
          else { widget.entry!.profile = x; st.save(); }
          st.changed(); Navigator.pop(c); widget.onDone();
        })),
      ]),
    ]);
  }
}

// ====================================================================== settings
class SettingsSheet extends StatefulWidget {
  final AppStore st; final VoidCallback onSaved;
  const SettingsSheet(this.st, this.onSaved, {super.key});
  @override
  State<SettingsSheet> createState() => _SettingsState();
}

class _SettingsState extends State<SettingsSheet> {
  late bool dnsOn, lan, cache; late int cc;
  late final d1 = TextEditingController(text: widget.st.dns1), d2 = TextEditingController(text: widget.st.dns2);
  @override
  void initState() { super.initState(); final s = widget.st; dnsOn = s.dnsOn; lan = s.bypassLan; cache = s.dnsCache; cc = s.congestion; }

  @override
  Widget build(BuildContext c) {
    final p = c.pal;
    return Column(crossAxisAlignment: CrossAxisAlignment.start, children: [
      sheetTitle(c, 'Settings'),
      ToggleRow('DNS', dnsOn ? 'Custom DNS servers are used' : 'Off · system DNS', dnsOn, (v) => setState(() => dnsOn = v)),
      if (dnsOn) ...[
        Padding(padding: const EdgeInsets.only(top: 10), child: Text('Custom DNS server', style: TextStyle(color: p.mut, fontSize: 12))),
        Row(children: [Expanded(child: Field('', d1, hint: 'DNS 1', type: TextInputType.number)), const SizedBox(width: 8), Expanded(child: Field('', d2, hint: 'DNS 2', type: TextInputType.number))]),
      ],
      ToggleRow('Bypass LAN', 'Local network skips the VPN', lan, (v) => setState(() => lan = v)),
      Padding(padding: const EdgeInsets.only(top: 18, bottom: 6), child: Text('Congestion control', style: TextStyle(color: p.mut, fontSize: 12))),
      Segmented(items: const ['Default', 'BBR', 'CUBIC'], sel: cc, onChanged: (i) => setState(() => cc = i)),
      Padding(padding: const EdgeInsets.only(top: 6), child: Text('TCP algorithm the server uses towards your phone. BBR = best on lossy / mobile links.', style: TextStyle(color: p.mut, fontSize: 11.5))),
      ToggleRow('DNS cache', 'Instant repeat lookups, lower ping', cache, (v) => setState(() => cache = v)),
      RowCard(onTap: () { Clipboard.setData(ClipboardData(text: widget.st.deviceUuid)); Toaster.show(c, 'HWID copied'); },
          child: Row(children: [Expanded(child: Column(crossAxisAlignment: CrossAxisAlignment.start, children: [
            Text('Device ID (HWID)', style: TextStyle(color: p.tx, fontSize: 15, fontWeight: FontWeight.bold)),
            Text(widget.st.deviceUuid, style: TextStyle(color: p.mut, fontSize: 12.5)),
          ])), Icon(Icons.copy, size: 18, color: p.mut)])),
      const SizedBox(height: 18),
      Row(children: [
        Expanded(child: GradButton('Cancel', () => Navigator.pop(c), ghost: true)), const SizedBox(width: 10),
        Expanded(child: GradButton('Save', () {
          final s = widget.st;
          s.dnsOn = dnsOn; s.dns1 = d1.text.trim(); s.dns2 = d2.text.trim(); s.bypassLan = lan; s.dnsCache = cache; s.congestion = cc;
          s.changed(); Navigator.pop(c); widget.onSaved();
        })),
      ]),
    ]);
  }
}

// ====================================================================== theme
class ThemeSheet extends StatelessWidget {
  final AppStore st; final ValueChanged<String> onPick;
  const ThemeSheet(this.st, this.onPick, {super.key});
  @override
  Widget build(BuildContext c) {
    final p = c.pal;
    return Column(crossAxisAlignment: CrossAxisAlignment.start, children: [
      sheetTitle(c, 'Theme'),
      const SizedBox(height: 8),
      GridView.count(crossAxisCount: 3, shrinkWrap: true, physics: const NeverScrollableScrollPhysics(), mainAxisSpacing: 10, crossAxisSpacing: 10, childAspectRatio: 1.05, children: [
        for (final t in themes) GestureDetector(onTap: () { onPick(t.id); Navigator.pop(c); }, child: AnimatedContainer(
          duration: const Duration(milliseconds: 200), padding: const EdgeInsets.all(8),
          decoration: BoxDecoration(color: t.bg, borderRadius: BorderRadius.circular(16),
              border: Border.all(color: st.themeId == t.id ? t.a : p.mut.withOpacity(.2), width: st.themeId == t.id ? 2.5 : 1)),
          child: Column(children: [
            Expanded(child: Container(decoration: BoxDecoration(color: t.card, borderRadius: BorderRadius.circular(10)), padding: const EdgeInsets.all(6),
              child: Column(crossAxisAlignment: CrossAxisAlignment.start, children: [
                Container(height: 8, width: 36, decoration: BoxDecoration(borderRadius: BorderRadius.circular(4), gradient: t.grad)),
                const SizedBox(height: 5), Container(height: 5, color: t.card2), const SizedBox(height: 4), Container(height: 5, width: 28, color: t.card2),
              ]))),
            const SizedBox(height: 6),
            Text(t.name, style: TextStyle(color: t.tx, fontSize: 12, fontWeight: FontWeight.w600)),
          ]))),
      ]),
    ]);
  }
}

// ====================================================================== about
class AboutSheet extends StatelessWidget {
  final String telegram, website;
  const AboutSheet({super.key, this.telegram = '', this.website = ''});
  @override
  Widget build(BuildContext c) {
    final p = c.pal;
    Widget card(Gradient? g, IconData ic, String t, String sub, String url) => GestureDetector(
      onTap: () { if (url.isNotEmpty) { launchUrl(Uri.parse(url), mode: LaunchMode.externalApplication); } else { Toaster.show(c, 'Link is not set'); } },
      child: Container(margin: const EdgeInsets.only(bottom: 10), padding: const EdgeInsets.all(14),
        decoration: BoxDecoration(gradient: g, color: g == null ? p.card2 : null, borderRadius: BorderRadius.circular(18)),
        child: Row(children: [
          Container(width: 48, height: 48, decoration: BoxDecoration(shape: g != null ? BoxShape.circle : BoxShape.rectangle, borderRadius: g != null ? null : BorderRadius.circular(14),
              color: g != null ? Colors.white24 : null, gradient: g == null ? p.grad : null), child: Icon(ic, color: Colors.white)),
          const SizedBox(width: 14),
          Expanded(child: Column(crossAxisAlignment: CrossAxisAlignment.start, children: [
            Text(t, style: TextStyle(color: g != null ? Colors.white : p.tx, fontSize: 15.5, fontWeight: FontWeight.bold)),
            Text(sub, maxLines: 1, overflow: TextOverflow.ellipsis, style: TextStyle(color: g != null ? Colors.white70 : p.mut, fontSize: 12)),
          ])),
          Text('›', style: TextStyle(color: g != null ? Colors.white : p.mut, fontSize: 26)),
        ])));
    return Column(crossAxisAlignment: CrossAxisAlignment.start, children: [
      sheetTitle(c, 'About'),
      Text('ANAJAK VPN · v${AppStore.appVersion}', style: TextStyle(color: p.mut, fontSize: 13)),
      const SizedBox(height: 14),
      card(const LinearGradient(colors: [Color(0xFF2AABEE), Color(0xFF1E88D6)]), Icons.send, 'Join us on Telegram channel', telegram.isEmpty ? 'News, updates and support' : telegram.replaceFirst('https://', ''), telegram),
      card(null, Icons.public, 'Website', website.isEmpty ? 'Not set' : website.replaceFirst('https://', ''), website),
      GestureDetector(onTap: () { Navigator.pop(c); showSheet(c, (_) => const _DocsSheet()); },
          child: RowCard(child: Row(children: [Icon(Icons.description_outlined, color: p.a), const SizedBox(width: 12),
            Expanded(child: Text('Subscription docs', style: TextStyle(color: p.tx, fontSize: 15))), Icon(Icons.chevron_right, color: p.mut)]))),
    ]);
  }
}

class _DocsSheet extends StatelessWidget {
  const _DocsSheet();
  @override
  Widget build(BuildContext c) => Column(crossAxisAlignment: CrossAxisAlignment.start, children: [
    sheetTitle(c, 'Subscription docs'),
    FutureBuilder<String>(future: rootBundle.loadString('assets/subscription_docs.txt'),
        builder: (_, s) => SelectableText(s.data ?? 'Subscription docs are not available.', style: TextStyle(color: c.pal.mut, fontSize: 12.5, fontFamily: 'Menlo', height: 1.4))),
    const SizedBox(height: 10),
    GradButton('Copy', () async { Clipboard.setData(ClipboardData(text: await rootBundle.loadString('assets/subscription_docs.txt'))); Toaster.show(c, 'Copied'); }, ghost: true),
  ]);
}

// ====================================================================== subscription
class SubscriptionSheet extends StatefulWidget {
  final AppStore st; final String? initialUrl; final void Function(String msg) onDone;
  const SubscriptionSheet(this.st, this.onDone, {super.key, this.initialUrl});
  @override
  State<SubscriptionSheet> createState() => _SubState();
}

class _SubState extends State<SubscriptionSheet> {
  late final url = TextEditingController(text: widget.initialUrl ?? ''), name = TextEditingController();
  bool busy = false, insecure = false, ssl = false; String? err;

  Future<void> _go() async {
    final u = url.text.trim();
    setState(() { busy = true; err = null; });
    final pv = await Subs.preview(widget.st, u, name.text.trim(), insecure: insecure);
    if (!mounted) return;
    if (pv.error != null) { setState(() { busy = false; err = pv.error; ssl = pv.sslTrust; }); return; }
    setState(() => busy = false);
    final lines = <String>[
      pv.existing ? 'Already in your list: it will be updated.' : 'This subscription will be added.',
      if (pv.title.isNotEmpty) 'Name: ${pv.title}',
      '${pv.servers} server${pv.servers == 1 ? '' : 's'}',
      if (pv.encrypted) 'Links are encrypted',
      if (pv.expire > 0) (pv.expired ? Subs.expiredText(pv.expire) : 'Expires ${Subs.fmtDate(pv.expire)} (${Subs.relative(pv.expire)})'),
      if (pv.invalid > 0) '${pv.invalid} link${pv.invalid == 1 ? '' : 's'} skipped',
    ];
    final ok = await confirmDialog(context, pv.existing ? 'Update subscription?' : 'Add subscription?', lines.join('\n'), ok: pv.existing ? 'Update' : 'Add');
    if (!ok || !mounted) return;
    setState(() => busy = true);
    final r = await Subs.commit(widget.st, pv);
    if (!mounted) return;
    if (r.error != null) { setState(() { busy = false; err = r.error; }); return; }
    Navigator.pop(context);
    widget.onDone(r.summary());
  }

  @override
  Widget build(BuildContext c) {
    final p = c.pal;
    return Column(crossAxisAlignment: CrossAxisAlignment.start, children: [
      sheetTitle(c, 'Import subscription URL'),
      Text('An https:// URL on your own server that returns the links (one per line: ajk://, vless:// or vmess://). Updates automatically every hour.', style: TextStyle(color: p.mut, fontSize: 12.5)),
      Field('Subscription URL', url, hint: 'https://example.com/sub.php?token=…&hwid={hwid}', type: TextInputType.url),
      Field('Name (optional)', name, hint: 'My Provider'),
      if (ssl || insecure) ToggleRow('Allow self-signed certificate', 'The first certificate is pinned', insecure, (v) => setState(() => insecure = v)),
      if (err != null) Padding(padding: const EdgeInsets.only(top: 12), child: Text(err!, style: const TextStyle(color: Palette.bad, fontSize: 13))),
      const SizedBox(height: 18),
      Row(children: [
        Expanded(child: GradButton('Cancel', () => Navigator.pop(c), ghost: true)), const SizedBox(width: 10),
        Expanded(child: busy ? Center(child: CircularProgressIndicator(color: p.a)) : GradButton('Add', _go)),
      ]),
    ]);
  }
}

// ====================================================================== groups
class GroupNameSheet extends StatefulWidget {
  final String title, initial; final String? exceptId; final AppStore st; final void Function(String) onOk;
  const GroupNameSheet(this.st, this.title, this.initial, this.onOk, {super.key, this.exceptId});
  @override
  State<GroupNameSheet> createState() => _GroupNameState();
}

class _GroupNameState extends State<GroupNameSheet> {
  late final ctl = TextEditingController(text: widget.initial); String? err;
  @override
  Widget build(BuildContext c) => Column(crossAxisAlignment: CrossAxisAlignment.start, children: [
        sheetTitle(c, widget.title),
        Field('Group name (max ${AppStore.maxGroupName} characters)', ctl, hint: 'Work', maxLength: AppStore.maxGroupName),
        if (err != null) Padding(padding: const EdgeInsets.only(top: 10), child: Text(err!, style: const TextStyle(color: Palette.bad, fontSize: 13))),
        const SizedBox(height: 16),
        Row(children: [
          Expanded(child: GradButton('Cancel', () => Navigator.pop(c), ghost: true)), const SizedBox(width: 10),
          Expanded(child: GradButton('Save', () {
            final n = AppStore.fitGroupName(ctl.text);
            if (n.isEmpty) { setState(() => err = 'Enter a name'); return; }
            if (widget.st.groupExists(n, widget.exceptId)) { setState(() => err = 'A group with this name exists'); return; }
            Navigator.pop(c); widget.onOk(n);
          })),
        ]),
      ]);
}

class AddToGroupSheet extends StatefulWidget {
  final AppStore st; final ServerGroup group; final void Function(int) onMoved;
  const AddToGroupSheet(this.st, this.group, this.onMoved, {super.key});
  @override
  State<AddToGroupSheet> createState() => _AddToGroupState();
}

class _AddToGroupState extends State<AddToGroupSheet> {
  final sel = <String>{};
  @override
  Widget build(BuildContext c) {
    final p = c.pal;
    final cand = widget.st.servers.where((s) => s.groupId != widget.group.id && s.subId == null).toList();
    return Column(crossAxisAlignment: CrossAxisAlignment.start, children: [
      Row(children: [Expanded(child: sheetTitle(c, 'Add servers to ${widget.group.name}')),
        TextButton(onPressed: () => setState(() { if (sel.length == cand.length) { sel.clear(); } else { sel..clear()..addAll(cand.map((e) => e.id)); } }),
            child: Text('Select all', style: TextStyle(color: p.a)))]),
      if (cand.isEmpty) Padding(padding: const EdgeInsets.all(14), child: Text('No servers to add.', style: TextStyle(color: p.mut))),
      for (final s in cand) CheckboxListTile(value: sel.contains(s.id), activeColor: p.a, contentPadding: EdgeInsets.zero,
          title: Text(s.profile.name, style: TextStyle(color: p.tx)), onChanged: (v) => setState(() { v == true ? sel.add(s.id) : sel.remove(s.id); })),
      const SizedBox(height: 14),
      Row(children: [
        Expanded(child: GradButton('Cancel', () => Navigator.pop(c), ghost: true)), const SizedBox(width: 10),
        Expanded(child: GradButton('Move ${sel.length}', () { if (sel.isEmpty) return; widget.st.moveToGroup(sel, widget.group.id); Navigator.pop(c); widget.onMoved(sel.length); })),
      ]),
    ]);
  }
}

// ====================================================================== themed popup menu (long press)
Future<String?> showThemedMenu(BuildContext c, Offset at, List<(String, IconData, String, bool)> items) {
  final p = c.pal;
  final size = MediaQuery.of(c).size;
  return showMenu<String>(
    context: c, color: p.card, elevation: 12, shape: RoundedRectangleBorder(borderRadius: BorderRadius.circular(16)),
    position: RelativeRect.fromLTRB(at.dx, at.dy, size.width - at.dx, size.height - at.dy),
    items: [for (final i in items) PopupMenuItem<String>(value: i.$1, child: Row(children: [
      Icon(i.$2, size: 19, color: i.$4 ? Palette.bad : p.mut), const SizedBox(width: 12),
      Text(i.$3, style: TextStyle(color: i.$4 ? Palette.bad : p.tx, fontSize: 14.5)),
    ]))],
  );
}

/// Manual paste: used when iOS blocks / hides the clipboard ("Allow Paste" denied, link copied as a URL object, ...).
class PasteImportSheet extends StatefulWidget {
  final void Function(String) onImport;
  const PasteImportSheet(this.onImport, {super.key});
  @override
  State<PasteImportSheet> createState() => _PasteImportState();
}

class _PasteImportState extends State<PasteImportSheet> {
  final ctl = TextEditingController();
  @override
  Widget build(BuildContext c) => Column(crossAxisAlignment: CrossAxisAlignment.start, children: [
        sheetTitle(c, 'Paste link'),
        Text('Long-press the box and choose Paste. Accepts ajk:// links (one per line) or a subscription URL.', style: TextStyle(color: c.pal.mut, fontSize: 12.5)),
        Field('Link', ctl, hint: 'ajk://...', lines: 6),
        const SizedBox(height: 16),
        Row(children: [
          Expanded(child: GradButton('Cancel', () => Navigator.pop(c), ghost: true)), const SizedBox(width: 10),
          Expanded(child: GradButton('Import', () { final t = ctl.text; Navigator.pop(c); widget.onImport(t); })),
        ]),
      ]);
}
