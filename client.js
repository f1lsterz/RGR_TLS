const net = require('net')
const crypto = require('crypto')

const client = new net.Socket()

// Generate client random value
let clientRandom = crypto.randomBytes(32)
let serverRandom
let sessionKey
let serverPublicKey

// Step 1: Send Client Hello
client.connect(5000, '127.0.0.1', () => {
	console.log('Connected to server')

	client.write(
		JSON.stringify({
			type: 'client_hello',
			random: clientRandom.toString('hex'),
		}),
	)
})

client.on('data', data => {
	const msg = JSON.parse(data.toString())

	// Step 2: Receive Server Hello
	if (msg.type === 'server_hello') {
		console.log('Server Hello received')

		serverRandom = Buffer.from(msg.random, 'hex')
		serverPublicKey = msg.publicKey

		// Step 4: Generate premaster secret
		const premaster = crypto.randomBytes(48)

		// Encrypt premaster with server public key
		const encrypted = crypto.publicEncrypt(serverPublicKey, premaster)

		client.write(
			JSON.stringify({
				type: 'premaster',
				data: encrypted.toString('hex'),
			}),
		)

		// Step 5: Generate session key
		sessionKey = crypto
			.createHash('sha256')
			.update(Buffer.concat([clientRandom, serverRandom, premaster]))
			.digest()

		console.log('Session key generated')
	}

	// Step 6: Receive "ready" from server
	if (msg.type === 'ready') {
		const decipher = crypto.createDecipheriv('aes-256-ecb', sessionKey, null)

		let decrypted = decipher.update(msg.data, 'hex', 'utf8')
		decrypted += decipher.final('utf8')

		console.log('Server says:', decrypted)

		// Client sends its own "ready"
		const cipherReady = crypto.createCipheriv('aes-256-ecb', sessionKey, null)
		let encryptedClientReady = cipherReady.update('ready', 'utf8', 'hex')
		encryptedClientReady += cipherReady.final('hex')

		client.write(
			JSON.stringify({
				type: 'ready',
				data: encryptedClientReady,
			}),
		)

		// Step 7: Send encrypted message
		const cipher = crypto.createCipheriv('aes-256-ecb', sessionKey, null)

		let encrypted = cipher.update('Hello secure world!', 'utf8', 'hex')
		encrypted += cipher.final('hex')

		client.write(
			JSON.stringify({
				type: 'secure_message',
				data: encrypted,
			}),
		)
	}
})
