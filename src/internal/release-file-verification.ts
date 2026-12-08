import { execFile } from 'node:child_process'
import { createHash } from 'node:crypto'
import { constants } from 'node:fs'
import { link, lstat, open, stat, writeFile } from 'node:fs/promises'
import { promisify } from 'node:util'

import type { DigestEnvelopeV1 } from '../digest-envelope.ts'

const executeFile = promisify(execFile)

export class ReleaseFileBoundaryError extends Error {
  readonly code: string

  constructor(code: string, message: string) {
    super(message)
    this.name = 'ReleaseFileBoundaryError'
    this.code = code
  }
}

export function releaseFileFailure(code: string, message: string): never {
  throw new ReleaseFileBoundaryError(code, message)
}

async function git(repository: string, args: readonly string[]): Promise<string> {
  try {
    const cleanEnv: NodeJS.ProcessEnv = { ...process.env }
    for (const key of Object.keys(cleanEnv)) {
      if (key.toUpperCase().startsWith('GIT_')) delete cleanEnv[key]
    }
    cleanEnv.GIT_TERMINAL_PROMPT = '0'
    cleanEnv.GCM_INTERACTIVE = 'Never'
    cleanEnv.GIT_OPTIONAL_LOCKS = '0'
    cleanEnv.GIT_CONFIG_NOSYSTEM = '1'
    const result = await executeFile('git', [
      '-c',
      `safe.directory=${repository}`,
      '-c',
      'core.fsmonitor=false',
      '-c',
      'core.untrackedCache=false',
      '-c',
      'diff.external=',
      '-c',
      'core.hooksPath=',
      '-C',
      repository,
      ...args,
    ], {
      encoding: 'utf8',
      maxBuffer: 1024 * 1024,
      windowsHide: true,
      env: cleanEnv,
    })
    return result.stdout
  } catch {
    return releaseFileFailure(
      'SOURCE_UNAVAILABLE',
      'The bound source repository cannot be verified.',
    )
  }
}

export async function inspectCleanSourceRevision(repository: string): Promise<string> {
  let repositoryStat
  try {
    repositoryStat = await stat(repository)
  } catch {
    return releaseFileFailure(
      'SOURCE_UNAVAILABLE',
      'The bound source repository cannot be verified.',
    )
  }
  if (!repositoryStat.isDirectory()) {
    return releaseFileFailure(
      'SOURCE_UNAVAILABLE',
      'The bound source repository cannot be verified.',
    )
  }
  const head = (await git(repository, ['rev-parse', '--verify', 'HEAD'])).trim()
  const trackedStatus = await git(repository, ['status', '--porcelain=v1', '--untracked-files=no'])
  if (trackedStatus.trim().length !== 0) {
    return releaseFileFailure(
      'SOURCE_NOT_CLEAN',
      'Tracked source changes are not represented by the revision.',
    )
  }
  return head
}

export async function readBoundedRegularUtf8File(
  path: string,
  maxBytes: number,
): Promise<string> {
  const preStatus = await lstat(path)
  if (preStatus.isSymbolicLink() || !preStatus.isFile() || preStatus.size > maxBytes) {
    throw new Error('path is not a bounded regular file')
  }
  const handle = await open(path, constants.O_RDONLY | (constants.O_NOFOLLOW ?? 0))
  try {
    const status = await handle.stat()
    if (!status.isFile() || status.size > maxBytes) {
      throw new Error('path is not a bounded regular file')
    }
    const chunks: Buffer[] = []
    let total = 0
    while (total <= maxBytes) {
      const chunk = Buffer.allocUnsafe(Math.min(64 * 1024, maxBytes + 1 - total))
      const result = await handle.read(chunk, 0, chunk.byteLength, null)
      if (result.bytesRead === 0) break
      chunks.push(chunk.subarray(0, result.bytesRead))
      total += result.bytesRead
      if (total > maxBytes) throw new Error('file exceeds bounded byte limit')
    }
    return Buffer.concat(chunks, total).toString('utf8')
  } finally {
    await handle.close()
  }
}

/**
 * Commit one staged file exclusively without overwriting an existing target.
 * Falls back to atomic `wx` creation when hard links are disallowed (e.g.
 * restricted Windows sandboxes or non-hardlink filesystems).
 */
export async function publishExclusiveFile(
  stagedFile: string,
  outputPath: string,
  content: string | Buffer,
): Promise<void> {
  try {
    await link(stagedFile, outputPath)
  } catch (error) {
    const code = (error as NodeJS.ErrnoException).code
    if (code !== 'EPERM' && code !== 'EXDEV' && code !== 'ENOTSUP') throw error
    await writeFile(outputPath, content, {
      ...(typeof content === 'string' ? { encoding: 'utf8' } : {}),
      flag: 'wx',
      mode: 0o600,
    })
  }
}

export async function digestRawFile(
  path: string,
  mediaType: string,
): Promise<DigestEnvelopeV1> {
  const hash = createHash('sha256')
  let byteLength = 0
  try {
    const preStatus = await lstat(path)
    if (preStatus.isSymbolicLink() || !preStatus.isFile()) {
      return releaseFileFailure(
        'EVIDENCE_FILE_UNAVAILABLE',
        'A bound release evidence file is unavailable.',
      )
    }
    const handle = await open(path, constants.O_RDONLY | (constants.O_NOFOLLOW ?? 0))
    try {
      const status = await handle.stat()
      if (!status.isFile()) {
        return releaseFileFailure(
          'EVIDENCE_FILE_UNAVAILABLE',
          'A bound release evidence file is unavailable.',
        )
      }
      const buffer = Buffer.allocUnsafe(64 * 1024)
      for (;;) {
        const result = await handle.read(buffer, 0, buffer.byteLength, null)
        if (result.bytesRead === 0) break
        byteLength += result.bytesRead
        hash.update(buffer.subarray(0, result.bytesRead))
      }
    } finally {
      await handle.close()
    }
  } catch (error) {
    if (error instanceof ReleaseFileBoundaryError) throw error
    return releaseFileFailure(
      'EVIDENCE_FILE_UNAVAILABLE',
      'A bound release evidence file is unavailable.',
    )
  }
  return {
    schemaVersion: 1,
    algorithm: 'sha256',
    mediaType,
    byteLength,
    canonicalization: 'raw-bytes',
    value: hash.digest('hex'),
  }
}

export function sameDigest(left: DigestEnvelopeV1, right: DigestEnvelopeV1): boolean {
  return left.schemaVersion === right.schemaVersion
    && left.algorithm === right.algorithm
    && left.mediaType === right.mediaType
    && left.byteLength === right.byteLength
    && left.canonicalization === right.canonicalization
    && left.value === right.value
}
