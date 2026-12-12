require 'xcodeproj'
p = Xcodeproj::Project.new(File.expand_path('Probe.xcodeproj', __dir__))
t = p.new_target(:application, 'Probe', :ios, '15.0')
g = p.main_group.new_group('App', 'App')
t.add_file_references([g.new_reference('main.m')])
t.build_configurations.each do |c|
  s = c.build_settings
  s['PRODUCT_BUNDLE_IDENTIFIER'] = 'com.tigisoftware.Filza'
  s['DEVELOPMENT_TEAM'] = '9BN79LUF9A'
  s['CODE_SIGN_STYLE'] = 'Automatic'
  s['GENERATE_INFOPLIST_FILE'] = 'YES'
  s['IPHONEOS_DEPLOYMENT_TARGET'] = '15.0'
  s['TARGETED_DEVICE_FAMILY'] = '1,2'
  s['SUPPORTS_MACCATALYST'] = 'NO'
  s['SUPPORTS_MAC_DESIGNED_FOR_IPHONE_IPAD'] = 'NO'
  s['SWIFT_VERSION'] = '5.0'
end
p.save
