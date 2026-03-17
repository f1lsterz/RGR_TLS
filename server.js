const net = require('net')
const crypto = require('crypto')

// Generate RSA key pair (used for secure premaster exchange)
const { publicKey, privateKey } = crypto.generateKeyPairSync('rsa', {
	modulusLength: 2048,
})

// Store random values for session key derivation
let clientRandom
let serverRandom = crypto.randomBytes(32)

// Create TCP server
const server = net.createServer(socket => {
	console.log('Client connected')

	socket.on('data', data => {
		const msg = JSON.parse(data.toString())

		// Step 1: Receive Client Hello
		if (msg.type === 'client_hello') {
			clientRandom = Buffer.from(msg.random, 'hex')

			console.log('Client Hello received')

			// Step 2: Send Server Hello + public key
			socket.write(
				JSON.stringify({
					type: 'server_hello',
					random: serverRandom.toString('hex'),
					publicKey: publicKey.export({ type: 'pkcs1', format: 'pem' }),
				}),
			)
		}

		// Step 4: Receive encrypted premaster secret
		if (msg.type === 'premaster') {
			const encrypted = Buffer.from(msg.data, 'hex')

			// Decrypt premaster using private key
			const premaster = crypto.privateDecrypt(privateKey, encrypted)

			console.log('Premaster decrypted')

			// Step 5: Generate session key
			const sessionKey = crypto
				.createHash('sha256')
				.update(Buffer.concat([clientRandom, serverRandom, premaster]))
				.digest()

			console.log('Session key generated')

			socket.sessionKey = sessionKey

			// Step 6: Send "ready" message encrypted with session key
			const cipher = crypto.createCipheriv('aes-256-ecb', sessionKey, null)
			let encryptedReady = cipher.update('ready', 'utf8', 'hex')
			encryptedReady += cipher.final('hex')

			socket.write(
				JSON.stringify({
					type: 'ready',
					data: encryptedReady,
				}),
			)
		}

		// Receive client "ready"
		if (msg.type === 'ready') {
			const decipher = crypto.createDecipheriv(
				'aes-256-ecb',
				socket.sessionKey,
				null,
			)

			let decrypted = decipher.update(msg.data, 'hex', 'utf8')
			decrypted += decipher.final('utf8')

			console.log('Client is ready:', decrypted)
		}

		// Step 7: Receive secure message over encrypted channel
		if (msg.type === 'secure_message') {
			const decipher = crypto.createDecipheriv(
				'aes-256-ecb',
				socket.sessionKey,
				null,
			)

			let decrypted = decipher.update(msg.data, 'hex', 'utf8')
			decrypted += decipher.final('utf8')

			console.log('Secure message:', decrypted)
		}
	})
})

server.listen(5000, () => {
	console.log('Server listening on port 5000')
})
