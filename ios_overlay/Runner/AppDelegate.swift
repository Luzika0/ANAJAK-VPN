import UIKit
import Flutter

@main
@objc class AppDelegate: FlutterAppDelegate {
    override func application(_ application: UIApplication,
                              didFinishLaunchingWithOptions launchOptions: [UIApplication.LaunchOptionsKey: Any]?) -> Bool {
        GeneratedPluginRegistrant.register(with: self)
        if let c = window?.rootViewController as? FlutterViewController { VpnBridge.shared.register(c.binaryMessenger) }
        return super.application(application, didFinishLaunchingWithOptions: launchOptions)
    }
}
