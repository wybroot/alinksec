import assert from 'node:assert/strict'
import test from 'node:test'
import { buildSbomInventory, parseDockerfiles, parseGoMod, parseNpmLock, verifySbomPolicy } from '../release/sbom-audit.mjs'

test('BKL-049 repository SBOM inventory covers Go, Maven, npm, and Docker base images and passes policy', () => {
  const inv = buildSbomInventory()
  assert.ok(inv.productVersion && inv.productVersion !== 'unknown')
  assert.ok(inv.go.goVersion.startsWith('1.'))
  assert.ok(inv.go.directCount >= 5)
  assert.ok(inv.maven.pomCount >= 5)
  assert.ok(inv.maven.dependencyCount >= 10)
  assert.ok(inv.npm.prodCount >= 10)
  assert.equal(inv.npm.missingIntegrityProd, 0)
  assert.ok(inv.dockerImages.length >= 4)
  assert.match(inv.inventorySha256, /^[0-9a-f]{64}$/)
  assert.equal(inv.scope, 'offline_dependency_and_image_inventory_not_live_cve_clearance')

  const verdict = verifySbomPolicy(inv)
  assert.deepEqual(verdict, { ok: true, issues: [] })
})

test('BKL-049 SBOM policy rejects floating :latest images, SNAPSHOT Maven deps, and unhashed npm prod packages', () => {
  const inv = buildSbomInventory()
  const broken = structuredClone(inv)
  broken.dockerImages.push({ file: 'Dockerfile.bad', image: 'ubuntu:latest', pinned: false })
  broken.maven.dependencies.push({ groupId: 'org.example', artifactId: 'beta', version: '1.0.0-SNAPSHOT', scope: 'compile' })
  broken.npm.missingIntegrityProd = 2

  const verdict = verifySbomPolicy(broken)
  assert.equal(verdict.ok, false)
  assert.ok(verdict.issues.includes('unpinned_docker_base:Dockerfile.bad:ubuntu:latest'))
  assert.ok(verdict.issues.includes('maven_snapshot:org.example:beta:1.0.0-SNAPSHOT'))
  assert.ok(verdict.issues.includes('npm_prod_missing_integrity:2'))
})

test('BKL-049 parsers handle go.mod require blocks and package-lock integrity deterministically', () => {
  const go = parseGoMod('module example\ngo 1.24.0\nrequire (\n  github.com/a/b v1.2.3\n  github.com/c/d v0.1.0 // indirect\n)\n')
  assert.equal(go.goVersion, '1.24.0')
  assert.equal(go.directCount, 1)
  assert.equal(go.totalCount, 2)

  const npm = parseNpmLock(JSON.stringify({
    lockfileVersion: 3,
    packages: {
      '': { name: 'web' },
      'node_modules/vue': { version: '3.5.0', integrity: 'sha512-abc' },
      'node_modules/vitest': { version: '2.0.0', dev: true },
      'node_modules/unhashed-prod': { version: '1.0.0' },
    },
  }))
  assert.equal(npm.prodCount, 2)
  assert.equal(npm.missingIntegrityProd, 1)
})
