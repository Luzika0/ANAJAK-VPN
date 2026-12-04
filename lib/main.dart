import 'dart:async';
import 'dart:ui' as ui;
import 'package:flutter/material.dart';
import 'package:flutter/services.dart';
import 'profile.dart';
import 'store.dart';
import 'theme.dart';
import 'ui/home.dart';

Future<void> main() async {
  WidgetsFlutterBinding.ensureInitialized();
  final st = AppStore();
  await st.init();
  runApp(AjkApp(st));
}

/// Root: animates between palettes (350 ms fade) and hands the current one to the tree.
class AjkApp extends StatefulWidget {
  final AppStore st;
  const AjkApp(this.st, {super.key});
  @override
  State<AjkApp> createState() => _AjkAppState();
}

class _AjkAppState extends State<AjkApp> with SingleTickerProviderStateMixin {
  late Palette from, to;
  late final AnimationController ac = AnimationController(vsync: this, duration: const Duration(milliseconds: 350));

  @override
  void initState() {
    super.initState();
    from = to = themeById(widget.st.themeId);
    ac.value = 1;
  }

  void pickTheme(String id) {
    final cur = Palette.lerp(from, to, Curves.easeOut.transform(ac.value));
    from = cur; to = themeById(id);
    widget.st.themeId = id; widget.st.changed();
    ac.forward(from: 0);
  }

  @override
  Widget build(BuildContext context) => AnimatedBuilder(
        animation: ac,
        builder: (_, __) {
          final p = Palette.lerp(from, to, Curves.easeOut.transform(ac.value));
          SystemChrome.setSystemUIOverlayStyle(p.dark ? SystemUiOverlayStyle.light : SystemUiOverlayStyle.dark);
          return PaletteScope(p: p, child: MaterialApp(
            debugShowCheckedModeBanner: false, title: 'AJK VPN',
            theme: ThemeData(brightness: p.dark ? Brightness.dark : Brightness.light, scaffoldBackgroundColor: p.bg, useMaterial3: true,
                colorScheme: ColorScheme.fromSeed(seedColor: p.a, brightness: p.dark ? Brightness.dark : Brightness.light)),
            home: HomePage(widget.st, pickTheme),
          ));
        },
      );

  @override
  void dispose() { ac.dispose(); super.dispose(); }
}
