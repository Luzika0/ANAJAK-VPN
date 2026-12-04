import 'dart:async';
import 'dart:ui' as ui;
import 'package:flutter/material.dart';
import 'package:flutter/services.dart';
import '../profile.dart';
import '../store.dart';
import '../theme.dart';
import 'sheets.dart';
import 'widgets.dart';

class HomePage extends StatefulWidget {
  final AppStore st; final ValueChanged<String> pickTheme;
  const HomePage(this.st, this.pickTheme, {super.key});
  @override
  State<HomePage> createState() => _HomeState();
}

class _HomeState extends State<HomePage> with WidgetsBindingObserver, TickerProviderStateMixin {
  AppStore get st => widget.st;
  final scaffold = GlobalKey<ScaffoldState>();
  late final AnimationController pulse = AnimationController(vsync: this, duration: const Duration(milliseconds: 1600))..repeat();
  String? clip;                  // text in the clipboard that can be imported
  String _listKey = '';
  VpnStatus? _last;
  Timer? _tick;

  @override
  void initState() {
    super.initState();
    WidgetsBinding.instance.addObserver(this);
    st.addListener(_onStore);
    _tick = Timer.periodic(const Duration(seconds: 1), (_) { if (st.status == VpnStatus.connected && mounted) setState(() {}); });
    WidgetsBinding.instance.addPostFrameCallback((_) { _checkClipboard(); _initialLink(); });
  }

  @override
  void dispose() { WidgetsBinding.instance.removeObserver(this); st.removeListener(_onStore); _tick?.cancel(); pulse.dispose(); super.dispose(); }

  @override
  void didChangeAppLifecycleState(AppLifecycleState s) { if (s == AppLifecycleState.resumed) _checkClipboard(); }

  /// ajk:// links opened from outside the app.
  @override
  Future<bool> didPushRouteInformation(RouteInformation info) async { _openedLink(info.uri.toString()); return true; }
  void _initialLink() { final r = WidgetsBinding.instance.platformDispatcher.defaultRouteName; if (r.toLowerCase().startsWith('ajk:')) _openedLink(r); }
  Future<void> _openedLink(String l) async {
    final r = await st.importText(l);
    if (!mounted) return;
    toast(r.added > 0 ? 'Server imported' : 'No valid ajk:// link found');
  }

  void _onStore() {
    if (!mounted) return;
    if (_last != st.status) {
      final prev = _last; _last = st.status;
      if (prev != null) {
        if (st.status == VpnStatus.connected && prev == VpnStatus.connecting) toast('Connected');
        else if (st.status == VpnStatus.idle && (prev == VpnStatus.connected || prev == VpnStatus.connecting)) toast('Disconnected');
        else if (st.status == VpnStatus.error) toast(st.error ?? 'Connection failed');
      }
    }
    setState(() {});
  }

  void toast(String m, {String? action, VoidCallback? onAction}) => Toaster.show(context, m, action: action, onAction: onAction);

  // ------------------------------------------------------------------ clipboard
  Future<void> _checkClipboard() async {
    try {
      if (!await Clipboard.hasStrings()) { if (clip != null) setState(() => clip = null); return; }
      final t = (await Clipboard.getData('text/plain'))?.text ?? '';
      final sub = Subs.urlIn(t);
      final ok = sub != null || await st.hasNewLinks(t);
      if (mounted) setState(() => clip = ok ? t : null);
    } catch (_) {}
  }

  Future<void> importFromClipboard() async {
    final t = (await Clipboard.getData('text/plain'))?.text ?? '';
    if (t.trim().isEmpty) { toast('Clipboard is empty — copy an ajk:// link or a subscription URL first'); return; }
    await _importText(t);
  }

  Future<void> _importText(String t) async {
    final sub = Subs.urlIn(t);
    if (sub != null) { setState(() => clip = null); showSheet(context, (_) => SubscriptionSheet(st, (m) => toast(m), initialUrl: sub)); return; }
    final r = await st.importText(t);
    setState(() => clip = null);
    if (r.added > 0) { toast(r.added == 1 ? 'Server imported' : '${r.added} servers imported'); }
    else if (r.duplicates > 0) { toast('Already in your list'); }
    else if (st.wrongDevice > 0) { toast('This link is locked to another device UUID (yours is in Settings)'); }
    else { toast('No valid ajk:// link found'); }
  }

  // ------------------------------------------------------------------ actions
  Future<void> power() async {
    if (st.status == VpnStatus.connected || st.status == VpnStatus.connecting) { await st.disconnect(); return; }
    if (st.selected == null) { toast(st.servers.isEmpty ? 'Add a server first' : 'No server selected'); return; }
    await st.connect();
  }

  void deleteServer(ServerEntry e) {
    if (st.status == VpnStatus.connected && st.connectedId == e.id) { toast('Disconnect before deleting this server'); return; }
    final idx = st.servers.indexOf(e);
    st.remove(e.id);
    toast('Deleted ${e.profile.name}', action: 'Undo', onAction: () { st.servers.insert(idx.clamp(0, st.servers.length), e); st.selectedId ??= e.id; st.changed(); });
  }

  Future<void> share(ServerEntry e) async {
    Clipboard.setData(ClipboardData(text: await e.profile.toShareLink()));
    toast('Copied to clipboard');
  }

  Future<void> cardMenu(ServerEntry e, Offset at) async {
    final inSub = e.subId != null;
    final r = await showThemedMenu(context, at, [
      ('test', Icons.bolt, 'Test latency', false),
      if (!e.profile.lock) ('copy', Icons.link, 'Copy link', false),
      if (!e.profile.lock) ('dup', Icons.copy, 'Duplicate', false),
      if (!inSub) ('move', Icons.folder_outlined, 'Move to group', false),
      ('del', Icons.delete_outline, 'Delete', true),
    ]);
    switch (r) {
      case 'test': st.ping(e);
      case 'copy': share(e);
      case 'dup': final d = e.profile.copy()..name = st.uniqueName(e.profile.name); st.add(d); toast('Duplicated');
      case 'move': moveMenu(e, at);
      case 'del': deleteServer(e);
    }
  }

  Future<void> moveMenu(ServerEntry e, Offset at) async {
    if (e.subId != null) { toast('Subscription servers cannot be moved'); return; }
    final opts = <(String, IconData, String, bool)>[
      for (final g in st.groups) if (!st.isSubGroup(g.id) && g.id != e.groupId) ('g:${g.id}', Icons.folder_outlined, g.name, false),
      if (e.groupId != null) ('none', Icons.folder_off_outlined, 'Remove from group', false),
    ];
    if (opts.isEmpty) { toast('Create a group first'); return; }
    final r = await showThemedMenu(context, at, opts);
    if (r == null) return;
    final before = e.groupId;
    final gid = r == 'none' ? null : r.substring(2);
    st.moveToGroup([e.id], gid);
    toast(gid != null ? 'Moved to ${st.group(gid)?.name}' : 'Removed from group', action: 'Undo', onAction: () => st.moveToGroup([e.id], before));
  }

  void newGroup() => showSheet(context, (_) => GroupNameSheet(st, 'New group', '', (n) { final g = st.addGroup(n); st.setGroup(g.id); toast('Group ${g.name} created'); }));

  Future<void> chipMenu(ServerGroup g, Offset at) async {
    final sub = st.subs.where((s) => s.groupId == g.id).firstOrNull;
    final r = await showThemedMenu(context, at, [
      if (sub != null) ('upd', Icons.refresh, 'Update subscription', false),
      if (sub == null) ('add', Icons.add, 'Add servers', false),
      ('ren', Icons.edit_outlined, 'Rename', false),
      ('del', Icons.delete_outline, sub != null ? 'Delete subscription' : 'Delete group', true),
    ]);
    switch (r) {
      case 'upd': toast('Updating subscription…'); final x = await Subs.update(st, sub!); toast(x.error ?? x.summary());
      case 'add': showSheet(context, (_) => AddToGroupSheet(st, g, (n) => toast(n == 1 ? '1 server moved to ${g.name}' : '$n servers moved to ${g.name}')));
      case 'ren': showSheet(context, (_) => GroupNameSheet(st, 'Rename group', g.name, (n) => st.renameGroup(g.id, n), exceptId: g.id));
      case 'del':
        if (sub != null) {
          if (st.status == VpnStatus.connected && st.find(st.connectedId)?.subId == sub.id) { toast('Disconnect first'); return; }
          if (await confirmDialog(context, 'Delete subscription?', 'The subscription and its servers will be removed.', ok: 'Delete', danger: true)) { Subs.removeSub(st, sub); toast('Subscription deleted'); }
        } else {
          final idx = st.groups.indexOf(g); final ids = st.servers.where((s) => s.groupId == g.id).map((s) => s.id).toList();
          st.removeGroup(g.id);
          toast('Deleted group ${g.name}', action: 'Undo', onAction: () => st.restoreGroup(g, idx, ids));
        }
    }
  }

  // ------------------------------------------------------------------ build
  @override
  Widget build(BuildContext c) {
    final p = c.pal;
    final rows = st.visible();
    final key = st.currentGroup ?? 'all';
    final waterfall = key != _listKey; _listKey = key;
    return Scaffold(
      key: scaffold, backgroundColor: p.bg, drawer: _drawer(c),
      body: SafeArea(bottom: false, child: Column(children: [
        _header(c),
        if (clip != null) _banner(c),
        if (st.groups.isNotEmpty) _chips(c),
        Expanded(child: rows.isEmpty ? _empty(c) : ListView.builder(
          key: ValueKey(key), padding: const EdgeInsets.fromLTRB(16, 6, 16, 150), itemCount: rows.length,
          itemBuilder: (_, i) => _Appear(index: i, play: waterfall || i < 12, child: _card(c, rows[i])))),
      ])),
      bottomNavigationBar: _footer(c),
    );
  }

  Widget _header(BuildContext c) {
    final p = c.pal;
    final sub = switch (st.status) {
      VpnStatus.idle => 'Not connected', VpnStatus.connecting => 'Connecting…', VpnStatus.connected => 'Connected', VpnStatus.error => 'Connection failed' };
    final col = st.status == VpnStatus.connected ? Palette.ok : st.status == VpnStatus.error ? Palette.bad : p.mut;
    return Padding(padding: const EdgeInsets.fromLTRB(8, 8, 8, 10), child: Row(children: [
      IconButton(onPressed: () => scaffold.currentState?.openDrawer(), icon: Icon(Icons.menu_rounded, color: p.tx, size: 26)),
      Expanded(child: Column(crossAxisAlignment: CrossAxisAlignment.start, children: [
        ShaderMask(shaderCallback: (r) => p.grad.createShader(r), child: const Text('AJK VPN', style: TextStyle(fontSize: 21, fontWeight: FontWeight.w800, color: Colors.white))),
        Text(sub, style: TextStyle(color: col, fontSize: 12.5, fontWeight: FontWeight.w600)),
      ])),
      IconButton(onPressed: newGroup, icon: Icon(Icons.create_new_folder_outlined, color: p.tx)),
    ]));
  }

  Widget _banner(BuildContext c) {
    final p = c.pal;
    final isSub = Subs.urlIn(clip) != null;
    return Container(margin: const EdgeInsets.fromLTRB(16, 0, 16, 10), padding: const EdgeInsets.fromLTRB(14, 8, 8, 8),
      decoration: BoxDecoration(color: p.card, borderRadius: BorderRadius.circular(16), border: Border.all(color: p.a.withOpacity(.35))),
      child: Row(children: [
        Icon(Icons.content_paste, color: p.a, size: 20), const SizedBox(width: 10),
        Expanded(child: Text(isSub ? 'Subscription URL found in clipboard' : 'ajk:// link found in clipboard', style: TextStyle(color: p.tx, fontSize: 13.5))),
        TextButton(onPressed: () => _importText(clip!), child: Text('Import', style: TextStyle(color: p.a, fontWeight: FontWeight.bold))),
        IconButton(onPressed: () => setState(() => clip = null), icon: Icon(Icons.close, size: 18, color: p.mut)),
      ]));
  }

  Widget _chips(BuildContext c) {
    final p = c.pal;
    Widget chip(String label, String? id, int n, [ServerGroup? g]) {
      final on = st.currentGroup == id;
      return Padding(padding: const EdgeInsets.only(right: 8), child: GestureDetector(
        onTap: () => st.setGroup(id),
        onLongPressStart: g == null ? null : (d) => chipMenu(g, d.globalPosition),
        child: AnimatedContainer(duration: const Duration(milliseconds: 220), padding: const EdgeInsets.symmetric(horizontal: 14, vertical: 8),
          decoration: BoxDecoration(borderRadius: BorderRadius.circular(20), gradient: on ? p.grad : null, color: on ? null : p.card),
          child: Row(children: [
            if (g != null) Padding(padding: const EdgeInsets.only(right: 6), child: Icon(st.isSubGroup(g.id) ? Icons.cloud_outlined : Icons.folder_outlined, size: 15, color: on ? Colors.white : p.mut)),
            Text(label, style: TextStyle(color: on ? Colors.white : p.tx, fontSize: 13.5, fontWeight: FontWeight.w600)),
            const SizedBox(width: 6),
            Text('$n', style: TextStyle(color: on ? Colors.white70 : p.mut, fontSize: 12)),
          ]))));
    }
    return SizedBox(height: 42, child: ListView(scrollDirection: Axis.horizontal, padding: const EdgeInsets.symmetric(horizontal: 16), children: [
      chip('All', null, st.servers.length), for (final g in st.groups) chip(g.name, g.id, st.count(g.id), g),
    ]));
  }

  Widget _empty(BuildContext c) {
    final p = c.pal;
    final g = st.group(st.currentGroup);
    return Center(child: Padding(padding: const EdgeInsets.all(30), child: Column(mainAxisSize: MainAxisSize.min, children: [
      Icon(Icons.inbox_outlined, size: 54, color: p.mut),
      const SizedBox(height: 12),
      Text(g != null ? '${g.name} is empty' : 'No servers yet', style: TextStyle(color: p.tx, fontSize: 17, fontWeight: FontWeight.bold)),
      const SizedBox(height: 6),
      Text(g != null ? 'Pick servers to move into this group.' : 'Copy an ajk:// link and tap Paste, or add a server by hand.', textAlign: TextAlign.center, style: TextStyle(color: p.mut, fontSize: 13.5)),
      const SizedBox(height: 18),
      SizedBox(width: 220, child: GradButton(g != null ? 'Add servers' : 'Import from clipboard', () {
        if (g != null) { showSheet(context, (_) => AddToGroupSheet(st, g, (n) => toast('$n servers moved to ${g.name}'))); } else { importFromClipboard(); }
      })),
    ])));
  }

  Widget _card(BuildContext c, ServerEntry e) {
    final p = c.pal;
    final pr = e.profile;
    final sel = e.id == st.selectedId;
    final active = st.status == VpnStatus.connected && st.connectedId == e.id;
    final gname = st.currentGroup == null ? st.group(e.groupId)?.name : null;
    String pingText = e.pingMs == ServerEntry.pingTesting ? '…' : e.pingMs == ServerEntry.pingFailed ? 'Timeout' : e.pingMs >= 0 ? '${e.pingMs} ms' : 'Test';
    final pingCol = e.pingMs >= 0 ? (e.pingMs < 400 ? Palette.ok : e.pingMs < 1000 ? Palette.warn : Palette.bad) : e.pingMs == ServerEntry.pingFailed ? Palette.bad : p.mut;
    Widget tag(String t, {Color? col, Gradient? g, Color? fg}) => Container(padding: const EdgeInsets.symmetric(horizontal: 8, vertical: 3),
        decoration: BoxDecoration(borderRadius: BorderRadius.circular(8), color: g == null ? (col ?? p.card2) : null, gradient: g),
        child: Text(t, style: TextStyle(color: fg ?? p.tx, fontSize: 11.5, fontWeight: FontWeight.w700)));
    final card = GestureDetector(
      onTap: () => pr.notice ? toast('Renew it, then update the subscription') : st.select(e.id),
      onLongPressStart: (d) => cardMenu(e, d.globalPosition),
      child: AnimatedContainer(duration: const Duration(milliseconds: 250), margin: const EdgeInsets.only(bottom: 10), padding: const EdgeInsets.fromLTRB(14, 12, 8, 12),
        decoration: BoxDecoration(borderRadius: BorderRadius.circular(18), color: p.card,
          gradient: sel ? LinearGradient(colors: [p.a.withOpacity(.16), p.b.withOpacity(.10)]) : null,
          border: Border.all(color: sel ? p.a.withOpacity(.55) : Colors.transparent, width: 1.4),
          boxShadow: p.dark ? null : const [BoxShadow(color: Color(0x14000000), blurRadius: 12, offset: Offset(0, 4))]),
        child: Row(children: [
          AnimatedContainer(duration: const Duration(milliseconds: 380), curve: Curves.elasticOut, width: 4, height: sel ? 38 : 0, margin: EdgeInsets.only(right: sel ? 12 : 0),
              decoration: BoxDecoration(borderRadius: BorderRadius.circular(2), gradient: p.grad)),
          Expanded(child: Column(crossAxisAlignment: CrossAxisAlignment.start, children: [
            Row(children: [
              Flexible(child: Text(pr.name, maxLines: 1, overflow: TextOverflow.ellipsis, style: TextStyle(color: p.tx, fontSize: 15.5, fontWeight: FontWeight.w700))),
              if (active) ...[const SizedBox(width: 8), tag('ON', col: Palette.ok.withOpacity(.2), fg: Palette.ok)],
            ]),
            const SizedBox(height: 6),
            Row(children: [
              if (!pr.lock && !pr.notice) ...[tag(pr.typeTag, g: LinearGradient(colors: [p.a.withOpacity(.22), p.b.withOpacity(.22)])), const SizedBox(width: 6), if (pr.isTls) tag('tls')],
              if (gname != null) ...[const SizedBox(width: 6), Flexible(child: Text(gname.runes.length <= 5 ? gname : '${String.fromCharCodes(gname.runes.take(5))}...', maxLines: 1, style: TextStyle(color: p.mut, fontSize: 12)))],
              if (pr.notice) Text('Renew it, then update the subscription', style: TextStyle(color: p.mut, fontSize: 12.5)),
            ]),
          ])),
          if (!pr.notice) GestureDetector(onTap: () => st.ping(e), child: Padding(padding: const EdgeInsets.all(8), child: Text(pingText, style: TextStyle(color: pingCol, fontSize: 12.5, fontWeight: FontWeight.w700)))),
          if (!pr.lock && !pr.notice) ...[
            _ic(p, Icons.edit_outlined, () => showSheet(context, (_) => EditServerSheet(st, e, () => setState(() {})))),
            _ic(p, Icons.ios_share, () => share(e)),
          ],
          _ic(p, Icons.delete_outline, () => deleteServer(e), col: Palette.bad),
        ])));
    return Dismissible(key: ValueKey('d${e.id}'), direction: DismissDirection.endToStart,
        confirmDismiss: (_) async { if (st.status == VpnStatus.connected && st.connectedId == e.id) { toast('Disconnect before deleting this server'); return false; } return true; },
        onDismissed: (_) => deleteServer(e), background: Container(margin: const EdgeInsets.only(bottom: 10), decoration: BoxDecoration(color: Palette.bad.withOpacity(.2), borderRadius: BorderRadius.circular(18)), alignment: Alignment.centerRight, padding: const EdgeInsets.only(right: 22), child: const Icon(Icons.delete_outline, color: Palette.bad)), child: card);
  }

  Widget _ic(Palette p, IconData i, VoidCallback f, {Color? col}) =>
      GestureDetector(onTap: f, behavior: HitTestBehavior.opaque, child: Padding(padding: const EdgeInsets.all(7), child: Icon(i, size: 19, color: col ?? p.mut)));

  String _fmt(int b) => b < 1024 ? '$b B' : b < 1048576 ? '${(b / 1024).toStringAsFixed(0)} KB' : b < 1073741824 ? '${(b / 1048576).toStringAsFixed(1)} MB' : '${(b / 1073741824).toStringAsFixed(2)} GB';

  Widget _footer(BuildContext c) {
    final p = c.pal;
    final sel = st.find(st.connectedId) ?? st.selected;
    String meta;
    switch (st.status) {
      case VpnStatus.idle: meta = st.servers.isEmpty ? 'Import a server to start' : 'Tap a server, then connect';
      case VpnStatus.connecting: meta = 'Handshaking with server';
      case VpnStatus.connected:
        final d = st.connectedAt == null ? Duration.zero : DateTime.now().difference(st.connectedAt!);
        String two(int n) => n.toString().padLeft(2, '0');
        meta = '↓ ${_fmt(st.downBytes)}  ·  ↑ ${_fmt(st.upBytes)}  ·  ${two(d.inHours)}:${two(d.inMinutes % 60)}:${two(d.inSeconds % 60)}';
      case VpnStatus.error: meta = st.error ?? '';
    }
    final on = st.status == VpnStatus.connected, busy = st.status == VpnStatus.connecting;
    return Container(
      padding: EdgeInsets.fromLTRB(18, 12, 14, MediaQuery.of(c).padding.bottom + 12),
      decoration: BoxDecoration(color: p.card, borderRadius: const BorderRadius.vertical(top: Radius.circular(26)),
          boxShadow: const [BoxShadow(color: Color(0x22000000), blurRadius: 20, offset: Offset(0, -4))]),
      child: Row(children: [
        Expanded(child: Column(mainAxisSize: MainAxisSize.min, crossAxisAlignment: CrossAxisAlignment.start, children: [
          Text(sel?.profile.name ?? 'No server selected', maxLines: 1, overflow: TextOverflow.ellipsis, style: TextStyle(color: p.tx, fontSize: 16, fontWeight: FontWeight.w700)),
          const SizedBox(height: 3),
          Text(meta, maxLines: 2, overflow: TextOverflow.ellipsis, style: TextStyle(color: st.status == VpnStatus.error ? Palette.bad : p.mut, fontSize: 12.5)),
        ])),
        const SizedBox(width: 12),
        GestureDetector(onTap: power, child: AnimatedBuilder(animation: pulse, builder: (_, __) => SizedBox(width: 74, height: 74, child: Stack(alignment: Alignment.center, children: [
          if (on) Container(width: 62 + 12 * pulse.value, height: 62 + 12 * pulse.value, decoration: BoxDecoration(shape: BoxShape.circle, color: Palette.ok.withOpacity(.28 * (1 - pulse.value)))),
          Container(width: 60, height: 60, decoration: BoxDecoration(shape: BoxShape.circle, gradient: on ? const LinearGradient(colors: [Palette.ok, Palette.ok2]) : p.grad,
              boxShadow: [BoxShadow(color: (on ? Palette.ok : p.a).withOpacity(.45), blurRadius: 16, offset: const Offset(0, 6))]),
            child: busy ? const Padding(padding: EdgeInsets.all(18), child: CircularProgressIndicator(strokeWidth: 3, color: Colors.white)) : const Icon(Icons.power_settings_new_rounded, color: Colors.white, size: 30)),
        ])))),
      ]),
    );
  }

  Widget _drawer(BuildContext c) {
    final p = c.pal;
    Widget section(String t) => Padding(padding: const EdgeInsets.fromLTRB(16, 18, 16, 6), child: Text(t.toUpperCase(), style: TextStyle(color: p.mut, fontSize: 11, letterSpacing: .9)));
    Widget item(IconData i, String t, VoidCallback f) => InkWell(borderRadius: BorderRadius.circular(14), onTap: () { Navigator.pop(c); f(); },
        child: Padding(padding: const EdgeInsets.symmetric(horizontal: 16, vertical: 13), child: Row(children: [Icon(i, color: p.a, size: 22), const SizedBox(width: 14), Expanded(child: Text(t, style: TextStyle(color: p.tx, fontSize: 15)))])));
    return Drawer(backgroundColor: p.card, shape: const RoundedRectangleBorder(borderRadius: BorderRadius.horizontal(right: Radius.circular(26))),
      child: SafeArea(child: ListView(padding: const EdgeInsets.symmetric(horizontal: 8), children: [
        Padding(padding: const EdgeInsets.fromLTRB(16, 18, 16, 4), child: Row(children: [
          Container(width: 46, height: 46, decoration: BoxDecoration(borderRadius: BorderRadius.circular(14), gradient: p.grad), child: const Icon(Icons.shield_outlined, color: Colors.white)),
          const SizedBox(width: 12),
          Column(crossAxisAlignment: CrossAxisAlignment.start, children: [Text('AJK VPN', style: TextStyle(color: p.tx, fontSize: 18, fontWeight: FontWeight.w800)), Text('Fast · Clean · Private', style: TextStyle(color: p.mut, fontSize: 12))]),
        ])),
        section('Servers'),
        item(Icons.content_paste, 'Import from clipboard', importFromClipboard),
        item(Icons.inbox_outlined, 'Import subscription URL', () => showSheet(context, (_) => SubscriptionSheet(st, (m) => toast(m)))),
        item(Icons.add, 'Add server manually', () => showSheet(context, (_) => EditServerSheet(st, null, () => setState(() {})))),
        item(Icons.bolt, 'Test all latency', () { if (st.servers.isEmpty) { toast('No servers yet'); return; } toast('Testing latency…'); st.pingAll(); }),
        item(Icons.copy, 'Copy all server links', () { final t = st.exportAll(); if (t.isEmpty) { toast('No servers yet'); return; } Clipboard.setData(ClipboardData(text: t)); toast('Copied to clipboard'); }),
        item(Icons.create_new_folder_outlined, 'New group', newGroup),
        section('Device'),
        item(Icons.link, 'HWID  ${st.deviceUuid}', () { Clipboard.setData(ClipboardData(text: st.deviceUuid)); toast('HWID copied'); }),
        section('App'),
        item(Icons.palette_outlined, 'Theme', () => showSheet(context, (_) => ThemeSheet(st, widget.pickTheme))),
        item(Icons.tune, 'Settings', () => showSheet(context, (_) => SettingsSheet(st, () => toast('Saved · reconnect to apply')))),
        item(Icons.info_outline, 'About', () => showSheet(context, (_) => const AboutSheet())),
      ])));
  }
}

/// Entrance animation: fade + 8 px rise, 30 ms stagger (first screenful / folder change).
class _Appear extends StatelessWidget {
  final int index; final bool play; final Widget child;
  const _Appear({required this.index, required this.play, required this.child});
  @override
  Widget build(BuildContext c) {
    if (!play) return child;
    return TweenAnimationBuilder<double>(
      tween: Tween(begin: 0, end: 1), duration: Duration(milliseconds: 250 + index.clamp(0, 12) * 30), curve: Curves.easeOutCubic,
      builder: (_, v, ch) => Opacity(opacity: v, child: Transform.translate(offset: Offset(0, 14 * (1 - v)), child: ch)), child: child);
  }
}
