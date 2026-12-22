import { describe, expect, it } from 'vitest'
import type { EnrollmentToken } from '@/api/types.gen'
import { composeFile, dockerRun, imageTag } from '@/lib/enroll'

const pin = 'a'.repeat(64)
const tok: EnrollmentToken = { token: 'ste_secret', kind: 'connector', site: 'office', name: 'nuc-1', expires_at: '', ca_sha256: pin, server: 'https://cp.example.com:9443' }

describe('imageTag', () => {
  it.each([
    ['v0.1.2', '0.1.2'],
    ['v1.10.0', '1.10.0'],
    ['dev', 'latest'],
    ['dev-0123456789ab-dirty', 'latest'],
    ['v0.1.2-rc1', 'latest'],
    [undefined, 'latest'],
  ])('%s runs %s', (v, want) => expect(imageTag(v)).toBe(want))
})

describe('dockerRun', () => {
  it('enrolls and runs in one command, with the image of the control plane', () => {
    expect(dockerRun('office', tok, undefined, 'v0.1.2')).toBe(
      'docker run -d --name st-office-nuc-1 --restart unless-stopped -v st-office-nuc-1:/data -e ST_ENROLL_TOKEN=ste_secret ' +
        `ghcr.io/theuker/securetunnel:0.1.2 connector -state-dir /data -server https://cp.example.com:9443 -ca-sha256 ${pin}`,
    )
  })
  it('falls back to the server from the settings', () => {
    expect(dockerRun('office', { ...tok, server: undefined }, 'https://cp.other.test:9443')).toContain('-server https://cp.other.test:9443 ')
  })
})

describe('composeFile', () => {
  it('passes everything as environment and hardens the container', () => {
    const y = composeFile('office', tok, undefined, 'v0.1.2')
    for (const want of [
      '  st-office-nuc-1:\n',
      'image: ghcr.io/theuker/securetunnel:0.1.2\n',
      'command: ["connector", "-state-dir", "/data"]\n',
      'ST_SERVER: https://cp.example.com:9443\n',
      `ST_CA_SHA256: ${pin}\n`,
      'ST_ENROLL_TOKEN: ste_secret\n',
      '- state:/data\n',
      'read_only: true\n',
      'cap_drop: [ALL]\n',
    ]) {
      expect(y).toContain(want)
    }
  })
})
