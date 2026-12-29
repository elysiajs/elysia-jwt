import { Elysia, t, ValidationError, getSchemaValidator } from 'elysia'
import type { AnySchema, UnwrapSchema } from 'elysia/types'

import {
	SignJWT,
	jwtVerify,
	type CryptoKey,
	type JWK,
	type KeyObject,
	type JoseHeaderParameters,
	type JWTVerifyOptions
} from 'jose'

type Prettify<T> = {
	[K in keyof T]: T[K]
} & {}

type NormalizedClaim = 'nbf' | 'exp' | 'iat'

type AllowClaimValue =
	| string
	| number
	| boolean
	| null
	| undefined
	| AllowClaimValue[]
	| { [key: string]: AllowClaimValue }
type ClaimType = Record<string, AllowClaimValue>

type UnwrapSchemaWithFallback<
	Schema extends AnySchema | undefined,
	Fallback = unknown
> = Schema extends AnySchema ? UnwrapSchema<NonNullable<Schema>> : Fallback

/**
 * This interface is a specific, strongly-typed representation of the
 * standard claims found in a JWT payload.
 *
 * It is re-declared here to override potentially generic definitions from
 * third-party libraries, ensuring the compiler knows every expected field.
 *
 * This interface can be modified as needed within the plugin to easily
 * accommodate custom claims for specific use cases.
 */
export interface JWTPayloadSpec {
	/**
	 * JWT Issuer
	 *
	 * @see {@link https://www.rfc-editor.org/rfc/rfc7519#section-4.1.1 RFC7519#section-4.1.1}
	 */
	iss?: string

	/**
	 * JWT Subject
	 *
	 * @see {@link https://www.rfc-editor.org/rfc/rfc7519#section-4.1.2 RFC7519#section-4.1.2}
	 */
	sub?: string

	/**
	 * JWT Audience
	 *
	 * @see {@link https://www.rfc-editor.org/rfc/rfc7519#section-4.1.3 RFC7519#section-4.1.3}
	 */
	aud?: string | string[]

	/**
	 * JWT ID
	 *
	 * @see {@link https://www.rfc-editor.org/rfc/rfc7519#section-4.1.7 RFC7519#section-4.1.7}
	 */
	jti?: string

	/**
	 * JWT Not Before
	 *
	 * @see {@link https://www.rfc-editor.org/rfc/rfc7519#section-4.1.5 RFC7519#section-4.1.5}
	 */
	nbf?: number

	/**
	 * JWT Expiration Time
	 *
	 * @see {@link https://www.rfc-editor.org/rfc/rfc7519#section-4.1.4 RFC7519#section-4.1.4}
	 */
	exp?: number

	/**
	 * JWT Issued At
	 *
	 * @see {@link https://www.rfc-editor.org/rfc/rfc7519#section-4.1.6 RFC7519#section-4.1.6}
	 */
	iat?: number
}

/**
 * This interface defines the shape of JWT payload fields that can be
 * provided as input when creating or signing a token.
 *
 * Unlike `JWTPayloadSpec`, values here may be expressed in more flexible forms,
 * such as relative time strings or control flags (e.g., `iat: true`).
 *
 * This interface is parsed and normalized by the plugin before becoming part
 * of the final JWT payload.
 */
export interface JWTPayloadInput extends Omit<JWTPayloadSpec, NormalizedClaim> {
	/**
	 * JWT Not Before
	 *
	 * @see {@link https://www.rfc-editor.org/rfc/rfc7519#section-4.1.5 RFC7519#section-4.1.5}
	 */
	nbf?: string | number

	/**
	 * JWT Expiration Time
	 *
	 * @see {@link https://www.rfc-editor.org/rfc/rfc7519#section-4.1.4 RFC7519#section-4.1.4}
	 */
	exp?: string | number

	/**
	 * JWT Issued At
	 *
	 * @see {@link https://www.rfc-editor.org/rfc/rfc7519#section-4.1.6 RFC7519#section-4.1.6}
	 */
	iat?: boolean
}

/**
 * Defines the types for the header parameters of a JWS.
 *
 * Much like `JWTPayloadSpec`, this interface is declared to provide strong,
 * explicit typing, allowing TypeScript to validate the header's structure
 * and provide accurate autocompletion.
 *
 * It can also be modified within the plugin to handle custom header
 * parameters required for specific development scenarios.
 */
export interface JWTHeaderParameters extends JoseHeaderParameters {
	/**
	 * JWS "alg" (Algorithm) Header Parameter
	 *
	 * @see {@link https://github.com/panva/jose/issues/210#jws-alg Algorithm Key Requirements}
	 */
	alg?: string

	/**
	 * This JWS Extension Header Parameter modifies the JWS Payload representation and the JWS Signing
	 * Input computation as per {@link https://www.rfc-editor.org/rfc/rfc7797 RFC7797}.
	 */
	b64?: true

	/** JWS "crit" (Critical) Header Parameter */
	crit?: string[]
}

export interface JWTOption<
	Name extends string | undefined = 'jwt',
	Schema extends AnySchema | undefined = undefined
> extends JWTHeaderParameters,
		JWTPayloadInput {
	/**
	 * Name to decorate method as
	 *
	 * ---
	 * @example
	 * For example, `jwt` will decorate Context with `Context.jwt`
	 *
	 * ```typescript
	 * app
	 *     .decorate({
	 *         name: 'myJWTNamespace',
	 *         secret: process.env.JWT_SECRETS
	 *     })
	 *     .get('/sign/:name', ({ myJWTNamespace, params }) => {
	 *         return myJWTNamespace.sign(params)
	 *     })
	 * ```
	 */
	name?: Name
	/**
	 * JWT Secret
	 *
	 * `string` and `Uint8Array` are HMAC secrets (HS256, HS384, HS512).
	 * An asymmetric `alg` (eg. RS256) requires a `CryptoKey`, `KeyObject` or `JWK`
	 */
	secret: string | Uint8Array | CryptoKey | JWK | KeyObject
	/**
	 * Type strict validation for JWT payload
	 */
	schema?: Schema
}

export const jwt = <
	const Name extends string = 'jwt',
	const Schema extends AnySchema | undefined = undefined
>({
	name = 'jwt' as Name,
	secret,
	schema,
	...defaultValues
}: // End JWT Payload
JWTOption<Name, Schema>) => {
	if (!secret) throw new Error("Secret can't be empty")

	const key =
		typeof secret === 'string' ? new TextEncoder().encode(secret) : secret

	const { alg } = defaultValues

	if (key instanceof Uint8Array) {
		if (alg && !alg.startsWith('HS'))
			throw new Error(
				`${alg} requires secret to be a CryptoKey, KeyObject or JWK instead of string or Uint8Array`
			)

		if (
			/-----BEGIN [A-Z0-9 ]*(PUBLIC KEY|CERTIFICATE)/.test(
				new TextDecoder().decode(key)
			)
		)
			throw new Error(
				"secret can't be a PEM public key or certificate, import it as a CryptoKey, KeyObject or JWK instead"
			)
	}

	const validator = schema
		? getSchemaValidator(schema, {
				modules: t.Module({}),
				validators: [
					t.Object({
						iss: t.Optional(t.String()),
						sub: t.Optional(t.String()),
						aud: t.Optional(
							t.Union([t.String(), t.Array(t.String())])
						),
						jti: t.Optional(t.String()),
						nbf: t.Optional(t.Number()),
						exp: t.Optional(t.Number()),
						iat: t.Optional(t.Number())
					})
				]
			})
		: undefined

	return new Elysia({
		name: '@elysiajs/jwt',
		seed: {
			name,
			secret,
			schema,
			...defaultValues
		}
	}).decorate(name as Name extends string ? Name : 'jwt', {
		sign(
			signValue: Prettify<
				Omit<
					UnwrapSchemaWithFallback<Schema, ClaimType>,
					NormalizedClaim
				> &
					JWTPayloadInput
			>
		) {
			const { nbf, exp, iat, ...data } = signValue

			/**
			 * @summary Creates the JWS (JSON Web Signature) header object.
			 *
			 * @description
			 * This constant builds the header part of the JWT, populating it with values
			 * from a `defaultValues` source object.
			 *
			 * It ensures essential fields have safe defaults by using the nullish
			 * coalescing operator (`??`):
			 * - `alg` (Algorithm) defaults to 'HS256' if not provided.
			 * - `typ` (Type) defaults to 'JWT' if not provided.
			 *
			 * The final object is type-asserted as `JWTHeaderParameters` to align with
			 * the expected JWS header structure.
			 *
			 * @property alg - The signing algorithm (e.g., 'HS256', 'RS256').
			 * @property [b64] - Indicates if the payload is Base64url-encoded.
			 * @property [crit] - A list of critical header parameters that must be understood.
			 * @property [cty] - The content type of the payload.
			 * @property [jku] - URL for the JSON Web Key Set.
			 * @property [jwk] - The JSON Web Key corresponding to the key used to sign.
			 * @property [kid] - A hint indicating which key was used to sign the JWT.
			 * @property typ - The type of the token, typically 'JWT'.
			 * @property [x5c] - The X.509 certificate chain.
			 * @property [x5t] - The X.509 certificate SHA-1 thumbprint.
			 * @property [x5u] - URL for the X.509 certificate chain.
			 */
			const JWTHeader = {
				alg: defaultValues.alg ?? 'HS256',
				b64: defaultValues.b64,
				crit: defaultValues.crit,
				cty: defaultValues.cty,
				jku: defaultValues.jku,
				jwk: defaultValues.jwk,
				kid: defaultValues.kid,
				typ: defaultValues.typ ?? 'JWT',
				x5c: defaultValues.x5c,
				x5t: defaultValues.x5t,
				x5u: defaultValues.x5u
			} as JWTHeaderParameters

			/**
			 * @summary Constructs a JWT payload object from a given data source.
			 *
			 * @description
			 * This constant assembles the final payload for a JWT by combining standard
			 * RFC 7519 claims with any other custom data present in the `data` object.
			 * * The initial properties (`aud`, `iss`, etc.) are explicitly defined for clarity,
			 * while the spread operator (`...data`) ensures all other properties from the
			 * source are included.
			 * * @warning
			 * The type assertion (`as ...`) is used to satisfy TypeScript but has significant
			 * trade-offs. By including `Record<string, unknown>`, the object effectively loses
			 * strong type safety for custom claims, treating them all as potentially unknown.
			 * This approach should be handled with care, as it bypasses stricter type checking
			 * in favor of flexibility.
			 */
			const JWTPayload = {
				/**
				 * Audience (aud): Identifies the recipients that the JWT is intended for.
				 */
				aud: data.aud ?? defaultValues.aud,

				/**
				 * Issuer (iss): Identifies the principal that issued the JWT.
				 */
				iss: data.iss ?? defaultValues.iss,

				/**
				 * JWT ID (jti): Provides a unique identifier for the JWT.
				 */
				jti: data.jti ?? defaultValues.jti,

				/**
				 * Subject (sub): Identifies the principal that is the subject of the JWT.
				 */
				sub: data.sub ?? defaultValues.sub,

				// Includes all other properties from the data source, both standard and custom,
				// excluding standard JWT claims like `nbf`, `exp` and `iat`.
				...data
			} as
				| Omit<JWTPayloadInput, NormalizedClaim>
				| Record<string, unknown>

			let jwt = new SignJWT({ ...JWTPayload }).setProtectedHeader({
				alg: JWTHeader.alg!,
				...JWTHeader
			})

			// Define 'nbf' (Not Before) if a value exists in either data or defaults.
			// The value from 'data' has priority over 'defaultValues'.
			const setNbf = 'nbf' in signValue ? nbf : defaultValues.nbf
			if (setNbf !== undefined) jwt = jwt.setNotBefore(setNbf)

			// Define 'exp' (Expiration Time) using the same priority logic.
			const setExp = 'exp' in signValue ? exp : defaultValues.exp
			if (setExp !== undefined) jwt = jwt.setExpirationTime(setExp)

			// Define 'iat' (Issued At). If a specific value is provided, use it.
			// Otherwise, if the claim is just marked as true, set it to the current time.
			const setIat = 'iat' in signValue ? iat : defaultValues.iat
			if (setIat !== false) jwt = jwt.setIssuedAt(new Date())

			return jwt.sign(key)
		},
		async verify(
			jwt?: string,
			options?: JWTVerifyOptions
		): Promise<
			| (UnwrapSchemaWithFallback<Schema, ClaimType> &
					Omit<JWTPayloadSpec, keyof UnwrapSchema<Schema, {}>>)
			| false
		> {
			if (!jwt) return false

			try {
				const data: any = (
					await jwtVerify(jwt, key, {
						...options,
						// Never trust `alg` from the token when one is configured
						algorithms:
							options?.algorithms ?? (alg ? [alg] : undefined)
					})
				).payload

				if (validator && !validator.Check(data))
					throw new ValidationError('JWT', validator, data)

				return data
			} catch {
				return false
			}
		}
	})
}

export default jwt
