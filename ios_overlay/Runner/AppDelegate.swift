import UIKit
import Flutter

@main
@objc class AppDelegate: FlutterAppDelegate {
    override func application(
        _ application: UIApplication,
        didFinishLaunchingWithOptions launchOptions: [UIApplication.LaunchOptionsKey: Any]?
    ) -> Bool {
        GeneratedPluginRegistrant.register(with: self)

        // Register AJK channels safely.
        if let registrar = self.registrar(forPlugin: "VpnBridge") {
            VpnBridge.shared.register(registrar.messenger())
        } else {
            assertionFailure("Could not create FlutterPluginRegistrar for VpnBridge")
        }

        return super.application(
            application,
            didFinishLaunchingWithOptions: launchOptions
        )
    }
}