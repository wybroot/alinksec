import { createHash } from 'node:crypto'
import { existsSync, readdirSync, readFileSync, writeFileSync } from 'node:fs'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'

const defaultRepoRoot = resolve(dirname(fileURLToPath(import.meta.url)), '../..')

export function parseGoMod(content) {
  const goVersion = content.match(/^go\s+([0-9.]+)/m)?.[1] || ''
  const modules = []
  let inRequire = false
  for (const rawLine of content.split(/\r?\n/)) {
    const line = rawLine.trim()
    if (!line || line.startsWith('//')) continue
    if (line === 'require (') { inRequire = true; continue }
    if (inRequire && line === ')') { inRequire = false; continue }
    const directSingle = line.match(/^require\s+(\S+)\s+(\S+)(.*)$/)
    const match = directSingle || (inRequire ? line.match(/^(\S+)\s+(\S+)(.*)$/) : null)
    if (match) {
      modules.push({
        name: match[1],
        version: match[2],
        indirect: match[3].includes('// indirect'),
      })
    }
  }
  modules.sort((a, b) => a.name.localeCompare(b.name) || a.version.localeCompare(b.version))
  return { goVersion, directCount: modules.filter(m => !m.indirect).length, totalCount: modules.length, modules }
}

export function parseMavenPoms(repoRoot) {
  const serverDir = join(repoRoot, 'server')
  const pomFiles = []
  const scan = dir => {
    for (const entry of readdirSync(dir, { withFileTypes: true })) {
      if (entry.name === 'target' || entry.name.startsWith('.')) continue
      const full = join(dir, entry.name)
      if (entry.isDirectory()) scan(full)
      else if (entry.name === 'pom.xml') pomFiles.push(full)
    }
  }
  if (existsSync(serverDir)) scan(serverDir)
  pomFiles.sort()

  const properties = {}
  const dependencies = new Map()
  for (const pom of pomFiles) {
    const xml = readFileSync(pom, 'utf8')
    const propsBlock = xml.match(/<properties>([\s\S]*?)<\/properties>/)?.[1] || ''
    for (const m of propsBlock.matchAll(/<([A-Za-z0-9_.-]+)>([^<]+)<\/\1>/g)) {
      properties[m[1]] = m[2].trim()
    }
  }
  const resolveProp = v => (v || '').replace(/\$\{([^}]+)\}/g, (_, k) => properties[k] || `\${${k}}`)
  for (const pom of pomFiles) {
    const xml = readFileSync(pom, 'utf8')
    for (const block of xml.matchAll(/<dependency>([\s\S]*?)<\/dependency>/g)) {
      const body = block[1]
      const groupId = body.match(/<groupId>([^<]+)<\/groupId>/)?.[1]?.trim() || ''
      const artifactId = body.match(/<artifactId>([^<]+)<\/artifactId>/)?.[1]?.trim() || ''
      const version = resolveProp(body.match(/<version>([^<]+)<\/version>/)?.[1]?.trim() || '')
      const scope = body.match(/<scope>([^<]+)<\/scope>/)?.[1]?.trim() || 'compile'
      if (!groupId || !artifactId || groupId === 'com.alinksec') continue
      const key = `${groupId}:${artifactId}:${scope}`
      if (!dependencies.has(key) || (version && !dependencies.get(key).version)) {
        dependencies.set(key, { groupId, artifactId, version: version || 'managed', scope })
      }
    }
  }
  const list = [...dependencies.values()].sort((a, b) =>
    a.groupId.localeCompare(b.groupId) || a.artifactId.localeCompare(b.artifactId) || a.scope.localeCompare(b.scope))
  return { pomCount: pomFiles.length, dependencyCount: list.length, dependencies: list }
}

export function parseNpmLock(content) {
  const lock = JSON.parse(content)
  const packages = lock.packages || {}
  const entries = []
  let prodCount = 0
  let missingIntegrityProd = 0
  for (const [pkgPath, meta] of Object.entries(packages)) {
    if (!pkgPath) continue
    const dev = Boolean(meta.dev)
    const hasIntegrity = typeof meta.integrity === 'string' && /^(sha256|sha384|sha512)-/.test(meta.integrity)
    if (!dev) {
      prodCount++
      if (!hasIntegrity && !meta.link) missingIntegrityProd++
    }
    entries.push({ path: pkgPath, version: meta.version || '', dev, hasIntegrity })
  }
  entries.sort((a, b) => a.path.localeCompare(b.path))
  return { lockfileVersion: lock.lockfileVersion || 0, totalCount: entries.length, prodCount, missingIntegrityProd }
}

export function parseDockerfiles(repoRoot) {
  const dockerDir = join(repoRoot, 'deploy/docker')
  const files = existsSync(dockerDir)
    ? readdirSync(dockerDir).filter(f => f.startsWith('Dockerfile')).sort()
    : []
  const images = []
  for (const file of files) {
    const content = readFileSync(join(dockerDir, file), 'utf8')
    for (const line of content.split(/\r?\n/)) {
      const m = line.trim().match(/^FROM\s+(?:--platform=\S+\s+)?(\S+)/i)
      if (!m) continue
      const ref = m[1]
      const pinned = ref === 'scratch' || ref.includes('@sha256:') || (ref.includes(':') && !ref.endsWith(':latest'))
      images.push({ file, image: ref, pinned })
    }
  }
  return images
}

export function buildSbomInventory(repoRoot = defaultRepoRoot) {
  const version = existsSync(join(repoRoot, 'VERSION'))
    ? readFileSync(join(repoRoot, 'VERSION'), 'utf8').trim()
    : 'unknown'
  const go = parseGoMod(readFileSync(join(repoRoot, 'agent/go.mod'), 'utf8'))
  const maven = parseMavenPoms(repoRoot)
  const npm = parseNpmLock(readFileSync(join(repoRoot, 'web/package-lock.json'), 'utf8'))
  const dockerImages = parseDockerfiles(repoRoot)

  const body = {
    schemaVersion: 1,
    productVersion: version,
    scope: 'offline_dependency_and_image_inventory_not_live_cve_clearance',
    go,
    maven,
    npm,
    dockerImages,
  }
  const digest = createHash('sha256').update(JSON.stringify(body)).digest('hex')
  return { ...body, inventorySha256: digest }
}

export function verifySbomPolicy(inventory) {
  const issues = []
  if (!inventory.go.goVersion) issues.push('missing_go_toolchain_version')
  if (inventory.go.totalCount === 0) issues.push('empty_go_module_inventory')
  if (inventory.maven.dependencyCount === 0) issues.push('empty_maven_dependency_inventory')
  for (const dep of inventory.maven.dependencies) {
    if (dep.version.includes('SNAPSHOT')) issues.push(`maven_snapshot:${dep.groupId}:${dep.artifactId}:${dep.version}`)
  }
  if (inventory.npm.prodCount === 0) issues.push('empty_npm_production_inventory')
  if (inventory.npm.missingIntegrityProd > 0) issues.push(`npm_prod_missing_integrity:${inventory.npm.missingIntegrityProd}`)
  for (const img of inventory.dockerImages) {
    if (!img.pinned) issues.push(`unpinned_docker_base:${img.file}:${img.image}`)
  }
  return { ok: issues.length === 0, issues }
}

if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  const args = process.argv.slice(2)
  const outIdx = args.indexOf('--out')
  const check = args.includes('--check')
  const inventory = buildSbomInventory()
  const verdict = verifySbomPolicy(inventory)
  const payload = JSON.stringify({ ...inventory, policy: verdict }, null, 2) + '\n'
  if (outIdx >= 0 && args[outIdx + 1]) {
    writeFileSync(resolve(args[outIdx + 1]), payload)
  } else {
    process.stdout.write(payload)
  }
  if (check && !verdict.ok) {
    console.error('SBOM policy check failed:', verdict.issues.join(', '))
    process.exit(1)
  }
}
