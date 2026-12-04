#!/usr/bin/env ruby
# Adds the PacketTunnel network extension to the Flutter Runner project and wires the shared Swift core.
# Usage (once, after `flutter create --platforms=ios .` and copying this ios/ folder over):   cd ios && ruby tools/setup_ios.rb
require 'xcodeproj'

proj_path = File.expand_path('../Runner.xcodeproj', __dir__)
proj = Xcodeproj::Project.open(proj_path)
runner = proj.targets.find { |t| t.name == 'Runner' } or abort('Runner target not found')
abort('already set up') if proj.targets.any? { |t| t.name == 'PacketTunnel' }

base_id = runner.build_configurations.first.build_settings['PRODUCT_BUNDLE_IDENTIFIER'] || 'com.ajkvpn.kh'
ext_id  = "#{base_id}.PacketTunnel"
team    = runner.build_configurations.first.build_settings['DEVELOPMENT_TEAM']

ext = proj.new_target(:app_extension, 'PacketTunnel', :ios, '16.0')

core = proj.main_group.find_subpath('Core', true)
core.set_source_tree('<group>'); core.set_path('Core')
core_refs = Dir[File.join(__dir__, '../Core/*.swift')].sort.map { |f| core.new_file(File.basename(f)) }
tun = proj.main_group.find_subpath('PacketTunnel', true)
tun.set_source_tree('<group>'); tun.set_path('PacketTunnel')
prov = tun.new_file('PacketTunnelProvider.swift')
tun.new_file('Info.plist'); tun.new_file('PacketTunnel.entitlements')

runner_group = proj.main_group['Runner']
bridge = runner_group.new_file('VpnBridge.swift')
runner_group.new_file('Runner.entitlements')

ext.add_file_references(core_refs + [prov])
runner.add_file_references(core_refs + [bridge])

ext.build_configurations.each do |c|
  s = c.build_settings
  s['PRODUCT_BUNDLE_IDENTIFIER'] = ext_id
  s['INFOPLIST_FILE'] = 'PacketTunnel/Info.plist'
  s['CODE_SIGN_ENTITLEMENTS'] = 'PacketTunnel/PacketTunnel.entitlements'
  s['SWIFT_VERSION'] = '5.0'
  s['IPHONEOS_DEPLOYMENT_TARGET'] = '16.0'
  s['TARGETED_DEVICE_FAMILY'] = '1,2'
  s['SKIP_INSTALL'] = 'YES'
  s['PRODUCT_NAME'] = '$(TARGET_NAME)'
  s['MARKETING_VERSION'] = '1.1.0'
  s['CURRENT_PROJECT_VERSION'] = '1'
  s['LD_RUNPATH_SEARCH_PATHS'] = '$(inherited) @executable_path/Frameworks @executable_path/../../Frameworks'
  s['DEVELOPMENT_TEAM'] = team if team
  s['CODE_SIGN_STYLE'] = 'Automatic'
end
runner.build_configurations.each do |c|
  c.build_settings['CODE_SIGN_ENTITLEMENTS'] = 'Runner/Runner.entitlements'
  c.build_settings['IPHONEOS_DEPLOYMENT_TARGET'] = '16.0'
end

embed = runner.new_copy_files_build_phase('Embed App Extensions')
embed.symbol_dst_subfolder_spec = :plug_ins
bf = embed.add_file_reference(ext.product_reference)
bf.settings = { 'ATTRIBUTES' => ['RemoveHeadersOnCopy'] }
runner.add_dependency(ext)
thin = runner.build_phases.find { |p| p.respond_to?(:name) && p.name.to_s =~ /Thin Binary/ }
if thin
  runner.build_phases.delete(embed)
  runner.build_phases.insert(runner.build_phases.index(thin), embed)   # avoids the Xcode "dependency cycle" with Flutter's script phases
end

proj.save
puts "PacketTunnel added (bundle id #{ext_id}). Open ios/Runner.xcworkspace, pick your Team for BOTH targets, and enable"
puts "the 'Network Extensions' capability (Packet Tunnel) for both App IDs in your Apple Developer account."
