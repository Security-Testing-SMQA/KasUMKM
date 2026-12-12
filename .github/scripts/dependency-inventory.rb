# Read both lockfile inventories without installing packages or evaluating the Gemfile.
require 'bundler'
require 'json'

input, output = ARGV
bom = JSON.parse(File.read(input))
root = bom.dig('metadata', 'component', 'bom-ref')
components = bom.fetch('components')
graph = bom.fetch('dependencies')
direct = graph.find { |entry| entry['ref'] == root }&.fetch('dependsOn')
abort 'Invalid npm SBOM' unless bom['bomFormat'] == 'CycloneDX' && root && direct&.any?
abort 'Expected npm components' unless components.any? && components.all? { |c| c.fetch('purl').start_with?('pkg:npm/') }
npm_count = components.size
npm_direct = direct.size

# The project's lockfile has a single, platform-independent spec per gem.
lock = Bundler::LockfileParser.new(File.read('Gemfile.lock'))
abort 'Empty Ruby inventory' if lock.dependencies.empty? || lock.specs.empty?
gems = lock.specs.to_h do |spec|
  abort "Unsupported gem platform for #{spec.name}" unless spec.platform.to_s == 'ruby'
  [spec.name, "pkg:gem/#{spec.name}@#{spec.version}"]
end
abort 'Ambiguous gem versions' unless gems.size == lock.specs.size

direct.concat(lock.dependencies.keys.map { |name| gems.fetch(name) })
lock.specs.each do |spec|
  ref = gems.fetch(spec.name)
  components << { 'type' => 'library', 'name' => spec.name, 'version' => spec.version.to_s,
                  'purl' => ref, 'bom-ref' => ref }
  graph << { 'ref' => ref, 'dependsOn' => spec.dependencies.map { |dep| gems.fetch(dep.name) }.uniq }
end

# Reject partial inventories before publishing the single source artifact.
refs = components.map { |component| component.fetch('bom-ref') }
edges = graph.to_h { |entry| [entry.fetch('ref'), entry.fetch('dependsOn', [])] }
abort 'Duplicate component references' unless refs.uniq.size == refs.size && edges.size == graph.size
seen = {}
pending = [root]
until pending.empty?
  ref = pending.pop
  next if seen[ref]

  seen[ref] = true
  pending.concat(edges.fetch(ref))
end
abort 'Incomplete dependency graph' unless seen.keys.sort == (refs + [root]).sort

File.write(output, JSON.generate(bom))
puts "npm: #{npm_count} components (#{npm_direct} direct), Ruby: #{gems.size} gems (#{lock.dependencies.size} direct)"
