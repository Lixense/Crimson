// Workaround that accesses Playwright's `launchServer` method in Python
// Without having to install the Node.js Playwright library.

const path = require('path')

// The driver shipped with playwright-python is a copy of playwright-core, so its
// entrypoint exposes `launchServer`. Resolve through the entrypoint rather than lib/
// internals, whose layout is private and changes between releases: 1.60 bundled
// lib/browserServerImpl.js away, which broke this script.
const driverPackage = process.argv[2]

let playwright
try {
    playwright = require(path.join(driverPackage, 'index.js'))
} catch (error) {
    console.error(`Error loading the Playwright driver from ${driverPackage}:`, error.message)
    process.exit(1)
}

process.stdin.setEncoding('utf8')

// Attach lifecycle listeners before reading configuration so an early terminal
// event cannot arrive between setup and browser launch. Resolve with a possible
// stream error instead of rejecting early, which would otherwise become an
// unhandled rejection while configuration is still being collected.
const stdinTerminated = new Promise((resolve) => {
    let settled = false
    const cleanup = () => {
        process.stdin.removeListener('end', onEnd)
        process.stdin.removeListener('close', onClose)
        process.stdin.removeListener('error', onError)
    }
    const finish = (error = null) => {
        if (settled)
            return
        settled = true
        cleanup()
        resolve(error)
    }
    const onEnd = () => finish()
    const onClose = () => finish()
    const onError = (error) => finish(error)

    process.stdin.once('end', onEnd)
    process.stdin.once('close', onClose)
    process.stdin.once('error', onError)
})

function parseOptions(data) {
    // A control frame may contain secrets. Report only its validity.
    try {
        const decoded = Buffer.from(data, 'base64')
        if (!data || decoded.toString('base64') !== data)
            throw new Error()
        const options = JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(decoded))
        const object = value => value !== null && typeof value === 'object' && !Array.isArray(value)
        const string = value => typeof value === 'string' && !value.includes('\0')
        if (!object(options) ||
            ('env' in options && (!object(options.env) || Object.entries(options.env).some(([key, value]) =>
                !key || key.includes('=') || !string(key) || !string(value)))) ||
            ('args' in options && (!Array.isArray(options.args) || !options.args.every(string))) ||
            ('headless' in options && typeof options.headless !== 'boolean') ||
            ('executablePath' in options && (!string(options.executablePath) || !options.executablePath)) ||
            ('port' in options && (!Number.isInteger(options.port) || options.port < 0 || options.port > 65535)))
            throw new Error()
        return options
    } catch {
        throw new Error('Invalid launch configuration')
    }
}

function collectData() {
    return new Promise((resolve, reject) => {
        let data = ''
        let settled = false

        const cleanup = () => {
            process.stdin.removeListener('data', onData)
            process.stdin.removeListener('end', onEnd)
            process.stdin.removeListener('close', onClose)
            process.stdin.removeListener('error', onError)
        }
        const finish = (encoded) => {
            if (settled)
                return
            settled = true
            cleanup()
            try {
                resolve(parseOptions(encoded))
            } catch (error) {
                reject(error)
            }
        }
        const onData = (chunk) => {
            const newline = chunk.indexOf('\n')
            const part = newline === -1 ? chunk : chunk.slice(0, newline)
            if (data.length + part.length > 4 * 1024 * 1024) {
                onError(new Error('Invalid launch configuration: frame exceeds 4 MiB'))
                process.stdin.pause()
                return
            }
            data += part
            if (newline !== -1)
                finish(data.endsWith('\r') ? data.slice(0, -1) : data)
        }
        // Accept the old EOF-delimited format as a fallback for direct callers.
        const onEnd = () => finish(data)
        const onClose = () => finish(data)
        const onError = (error) => {
            if (settled)
                return
            settled = true
            cleanup()
            reject(error)
        }

        process.stdin.on('data', onData)
        process.stdin.once('end', onEnd)
        process.stdin.once('close', onClose)
        process.stdin.once('error', onError)
        process.stdin.resume()
    })
}

async function main() {
    const options = await collectData()

    console.time('Server launched')
    console.info('Launching server...')
    const browserServer = await playwright.chromium.launchServer(options)
    console.timeEnd('Server launched')
    console.log('Websocket endpoint:\x1b[93m', browserServer.wsEndpoint(), '\x1b[0m')

    const stdinError = await stdinTerminated
    await browserServer.close()
    if (stdinError)
        throw stdinError
}

main().catch((error) => {
    console.error('Error launching server:', error.message)
    process.exit(1)
})
