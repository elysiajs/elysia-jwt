import { KeyObject } from 'crypto'

import { Elysia } from 'elysia'
import {
	exportJWK,
	exportSPKI,
	generateKeyPair,
	SignJWT,
	type JWTVerifyOptions
} from 'jose'

import { jwt, type JWTOption } from '../src'

import { describe, expect, it } from 'bun:test'

const encode = (value: string) => new TextEncoder().encode(value)

const token = (
	alg: string,
	key: Parameters<SignJWT['sign']>[0],
	name = 'attacker'
) => new SignJWT({ name }).setProtectedHeader({ alg }).sign(key)

const verify = async (
	config: Pick<JWTOption, 'secret' | 'alg'>,
	token: string,
	options?: JWTVerifyOptions
) => {
	const response = await new Elysia()
		.use(jwt(config))
		.get('/', async ({ jwt }) => ({
			result: await jwt.verify(token, options)
		}))
		.handle(new Request('http://localhost/'))

	return ((await response.json()) as { result: unknown }).result
}

const { publicKey, privateKey } = await generateKeyPair('RS256', {
	extractable: true
})
const pem = await exportSPKI(publicKey)
const imported = [
	publicKey,
	KeyObject.from(publicKey as any),
	await exportJWK(publicKey)
]

describe('JWT algorithm', () => {
	it('reject string or bytes secret with asymmetric alg', () => {
		for (const alg of ['RS256', 'PS256', 'ES256', 'EdDSA'])
			for (const secret of ['A', encode('A'), pem, encode(pem)])
				expect(() => jwt({ secret, alg })).toThrow(alg)
	})

	it('reject PEM public key or certificate as HMAC secret', () => {
		for (const label of [
			'PUBLIC KEY',
			'RSA PUBLIC KEY',
			'CERTIFICATE',
			'X509 CERTIFICATE'
		]) {
			const secret = `-----BEGIN ${label}-----\nAAAA\n-----END ${label}-----`

			expect(() => jwt({ secret })).toThrow('public')
			expect(() => jwt({ secret, alg: 'HS256' })).toThrow('public')
			expect(() => jwt({ secret: encode(secret) })).toThrow('public')
		}
	})

	it('reject token forged from public key', async () => {
		const forged = await token('HS256', encode(pem))

		for (const secret of imported) {
			expect(await verify({ secret }, forged)).toBe(false)
			expect(await verify({ secret, alg: 'RS256' }, forged)).toBe(false)
		}
	})

	it('accept asymmetric token when public key is imported', async () => {
		const valid = await token('RS256', privateKey, 'alice')

		for (const secret of imported) {
			expect(await verify({ secret }, valid)).toMatchObject({
				name: 'alice'
			})
			expect(await verify({ secret, alg: 'RS256' }, valid)).toMatchObject(
				{ name: 'alice' }
			)
		}
	})

	it('only accept configured alg', async () => {
		const config = { secret: 'A'.repeat(64), alg: 'HS512' }
		const hs256 = await token('HS256', encode(config.secret))
		const hs512 = await token('HS512', encode(config.secret), 'alice')

		expect(await verify(config, hs512)).toMatchObject({ name: 'alice' })
		expect(await verify(config, hs256)).toBe(false)

		// options without a usable `algorithms` must not lift the restriction
		expect(await verify(config, hs256, {})).toBe(false)
		expect(await verify(config, hs256, { algorithms: undefined })).toBe(
			false
		)

		// explicit `algorithms` still wins, eg. when rotating `alg`
		expect(
			await verify(config, hs256, { algorithms: ['HS256', 'HS512'] })
		).toMatchObject({ name: 'attacker' })
	})

	it('accept any HMAC alg when alg is not configured', async () => {
		const secret = 'A'.repeat(64)

		for (const alg of ['HS256', 'HS384', 'HS512'])
			expect(
				await verify({ secret }, await token(alg, encode(secret)))
			).toMatchObject({ name: 'attacker' })
	})
})
