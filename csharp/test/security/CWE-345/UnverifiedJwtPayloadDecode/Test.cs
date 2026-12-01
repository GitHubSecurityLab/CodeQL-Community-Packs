using System;
using System.Collections.Generic;
using System.IdentityModel.Tokens.Jwt;
using System.Linq;
using System.Security.Claims;
using System.Security.Cryptography;
using System.Text;
using System.Threading.Tasks;
using Microsoft.AspNetCore.WebUtilities;
using Microsoft.IdentityModel.JsonWebTokens;
using Microsoft.IdentityModel.Tokens;
using Newtonsoft.Json.Linq;

namespace JwtTests
{
    public class JwtPayload
    {
        public string Username { get; set; }
        public IList<string> Roles { get; set; }

        // BAD: the payload segment is base64-decoded and its claims are trusted
        // without checking the token signature.
        public static JwtPayload ParseJwt(string jwt)
        {
            var jwtPayloadBase64 = jwt.Split('.')[1]; // $ Source
            if (jwtPayloadBase64.Length % 4 != 0)
            {
                jwtPayloadBase64 = jwtPayloadBase64.PadRight(jwtPayloadBase64.Length + (4 - jwtPayloadBase64.Length % 4), '=');
            }

            var json = Encoding.UTF8.GetString(Convert.FromBase64String(jwtPayloadBase64)); // $ Alert
            var doc = JObject.Parse(json);
            return new JwtPayload
            {
                Username = (string)doc["username"],
                Roles = doc["roles"].Values<string>().ToList()
            };
        }
    }

    public class AuthService
    {
        // BAD: base64url payload normalized with Replace before decoding.
        public bool IsAdmin(string token)
        {
            var parts = token.Split(".");
            var payload = parts[1].Replace('-', '+').Replace('_', '/'); // $ Source
            var json = Encoding.UTF8.GetString(Convert.FromBase64String(payload)); // $ Alert
            return json.Contains("\"role\":\"admin\"");
        }

        // BAD: reading the signature for logging does not verify it.
        public bool IsAdminWithLoggedSignature(string token)
        {
            var parts = token.Split('.');
            Console.WriteLine(parts[2]);
            var json = Base64UrlEncoder.Decode(parts[1]); // $ Alert
            return json.Contains("\"role\":\"admin\"");
        }

        // BAD: Base64UrlEncoder.Decode on the payload segment.
        public string GetSubject(string token)
        {
            string[] parts = token.Split('.');
            var json = Base64UrlEncoder.Decode(parts[1]); // $ Alert
            return (string)JObject.Parse(json)["sub"];
        }

        // BAD: Base64UrlEncoder.DecodeBytes on the payload segment.
        public string GetSubjectFromBytes(string token)
        {
            var parts = token.Split('.');
            var json = Encoding.UTF8.GetString(Base64UrlEncoder.DecodeBytes(parts[1])); // $ Alert
            return (string)JObject.Parse(json)["sub"];
        }

        // BAD: WebEncoders.Base64UrlDecode on the payload segment.
        public string GetSubjectWithWebEncoders(string token)
        {
            var parts = token.Split('.');
            var json = Encoding.UTF8.GetString(WebEncoders.Base64UrlDecode(parts[1])); // $ Alert
            return (string)JObject.Parse(json)["sub"];
        }

        // BAD: Convert.TryFromBase64String on the payload segment.
        public string GetSubjectWithTryDecode(string token)
        {
            var parts = token.Split('.');
            var buffer = new byte[1024];
            if (!Convert.TryFromBase64String(parts[1], buffer, out var written)) // $ Alert
            {
                return null;
            }
            return (string)JObject.Parse(Encoding.UTF8.GetString(buffer, 0, written))["sub"];
        }

        // BAD: the payload segment reaches the decoder through a helper method.
        public string GetRoleViaHelper(string token)
        {
            var segments = token.Split('.');
            var json = DecodeSegment(segments[1]); // $ Source
            return (string)JObject.Parse(json)["role"];
        }

        private static string DecodeSegment(string segment)
        {
            var padded = segment.PadRight(segment.Length + (4 - segment.Length % 4) % 4, '=');
            return Encoding.UTF8.GetString(Convert.FromBase64String(padded)); // $ Alert
        }

        // GOOD: only the header segment is decoded, for example to read the "kid".
        public string GetKeyId(string token)
        {
            var parts = token.Split('.');
            var header = Encoding.UTF8.GetString(Base64UrlEncoder.DecodeBytes(parts[0]));
            return (string)JObject.Parse(header)["kid"];
        }

        // GOOD: the signature segment is verified before the payload is decoded.
        public string GetRoleVerified(string token, byte[] key)
        {
            var parts = token.Split('.');
            using var hmac = new HMACSHA256(key);
            var expected = hmac.ComputeHash(Encoding.ASCII.GetBytes(parts[0] + "." + parts[1]));
            var actual = Base64UrlEncoder.DecodeBytes(parts[2]);
            if (!CryptographicOperations.FixedTimeEquals(expected, actual))
            {
                throw new UnauthorizedAccessException();
            }
            var json = Base64UrlEncoder.Decode(parts[1]);
            return (string)JObject.Parse(json)["role"];
        }

        // GOOD: the signature segment is compared with an expected signature.
        public string GetRoleComparedSignature(string token, byte[] key)
        {
            var parts = token.Split('.');
            using var hmac = new HMACSHA256(key);
            var expected = Base64UrlEncoder.Encode(hmac.ComputeHash(Encoding.ASCII.GetBytes(parts[0] + "." + parts[1])));
            if (expected != parts[2])
            {
                throw new UnauthorizedAccessException();
            }
            var json = Base64UrlEncoder.Decode(parts[1]);
            return (string)JObject.Parse(json)["role"];
        }

        // GOOD: the token is validated by a JWT library and claims are read from the result.
        public string GetRoleValidated(string token, byte[] key)
        {
            var handler = new JwtSecurityTokenHandler();
            var parameters = new TokenValidationParameters
            {
                ValidateIssuerSigningKey = true,
                IssuerSigningKey = new SymmetricSecurityKey(key)
            };
            ClaimsPrincipal principal = handler.ValidateToken(token, parameters, out _);
            return principal.FindFirstValue("role");
        }

        // GOOD: the same token is validated with signing key validation enabled before decoding.
        public string GetRoleValidatedAndDecoded(string token, byte[] key)
        {
            var handler = new JwtSecurityTokenHandler();
            var parameters = new TokenValidationParameters
            {
                ValidateIssuerSigningKey = true,
                IssuerSigningKey = new SymmetricSecurityKey(key)
            };
            handler.ValidateToken(token, parameters, out _);
            var parts = token.Split('.');
            return Base64UrlEncoder.Decode(parts[1]);
        }

        // BAD: the payload is decoded before the token is validated.
        public string GetRoleDecodedBeforeValidation(string token, byte[] key)
        {
            var handler = new JwtSecurityTokenHandler();
            var parameters = new TokenValidationParameters
            {
                ValidateIssuerSigningKey = true,
                IssuerSigningKey = new SymmetricSecurityKey(key)
            };
            var parts = token.Split('.');
            var json = Base64UrlEncoder.Decode(parts[1]); // $ Alert
            handler.ValidateToken(token, parameters, out _);
            return json;
        }

        // BAD: ValidateToken alone does not establish signature validation.
        public string GetRoleWithUnvalidatedParameters(string token)
        {
            var handler = new JwtSecurityTokenHandler();
            var parameters = new TokenValidationParameters
            {
                ValidateIssuerSigningKey = false
            };
            handler.ValidateToken(token, parameters, out _);
            var parts = token.Split('.');
            return Base64UrlEncoder.Decode(parts[1]); // $ Alert
        }

        // GOOD: async validation is followed by a guard for an invalid result.
        public async Task<string> GetRoleValidatedAsyncAndDecoded(string token, byte[] key)
        {
            var handler = new JsonWebTokenHandler();
            var parameters = new TokenValidationParameters
            {
                ValidateIssuerSigningKey = true,
                IssuerSigningKey = new SymmetricSecurityKey(key)
            };
            var validation = await handler.ValidateTokenAsync(token, parameters);
            if (!validation.IsValid)
            {
                throw new UnauthorizedAccessException();
            }
            var parts = token.Split('.');
            return Base64UrlEncoder.Decode(parts[1]);
        }

        // BAD: the result of async validation is not checked before decoding.
        public async Task<string> GetRoleWithoutAsyncValidationGuard(string token, byte[] key)
        {
            var handler = new JsonWebTokenHandler();
            var parameters = new TokenValidationParameters
            {
                ValidateIssuerSigningKey = true,
                IssuerSigningKey = new SymmetricSecurityKey(key)
            };
            var validation = await handler.ValidateTokenAsync(token, parameters);
            var parts = token.Split('.');
            return Base64UrlEncoder.Decode(parts[1]); // $ Alert
        }

        // BAD/GOOD: verification after the first decode must not suppress that decode,
        // even when a later decode of the same split is preceded by a signature read.
        public string DecodeBeforeAndAfterSignature(string token, string expected)
        {
            var parts = token.Split('.');
            var payload = parts[1]; // $ Source
            var first = Base64UrlEncoder.Decode(payload); // $ Alert
            if (parts[2] != expected)
                throw new UnauthorizedAccessException();
            var second = Base64UrlEncoder.Decode(payload); // GOOD
            return first + second;
        }

        // BAD: the signature is read only on an optional path.
        public string DecodeAfterOptionalSignature(string token, string expected, bool check)
        {
            var parts = token.Split('.');
            if (check && parts[2] != expected)
                throw new UnauthorizedAccessException();
            return Base64UrlEncoder.Decode(parts[1]); // $ Alert
        }

        // BAD: catching a failed validation allows decoding an invalid token.
        public string DecodeAfterCaughtValidation(string token, byte[] key)
        {
            var handler = new JwtSecurityTokenHandler();
            var parameters = new TokenValidationParameters
            {
                ValidateIssuerSigningKey = true,
                IssuerSigningKey = new SymmetricSecurityKey(key)
            };
            try
            {
                handler.ValidateToken(token, parameters, out _);
            }
            catch (Exception)
            {
            }
            var parts = token.Split('.');
            return Base64UrlEncoder.Decode(parts[1]); // $ Alert
        }

        // BAD: the throw is conditional, so an invalid result may still be decoded.
        public async Task<string> DecodeAfterConditionalThrow(string token, byte[] key, bool reject)
        {
            var handler = new JsonWebTokenHandler();
            var parameters = new TokenValidationParameters
            {
                ValidateIssuerSigningKey = true,
                IssuerSigningKey = new SymmetricSecurityKey(key)
            };
            var validation = await handler.ValidateTokenAsync(token, parameters);
            if (!validation.IsValid)
            {
                if (reject)
                    throw new UnauthorizedAccessException();
            }
            var parts = token.Split('.');
            return Base64UrlEncoder.Decode(parts[1]); // $ Alert
        }

        // BAD: an invalid-result throw caught locally does not guard the decode.
        public async Task<string> DecodeAfterCaughtAsyncThrow(string token, byte[] key)
        {
            var handler = new JsonWebTokenHandler();
            var parameters = new TokenValidationParameters
            {
                ValidateIssuerSigningKey = true,
                IssuerSigningKey = new SymmetricSecurityKey(key)
            };
            var validation = await handler.ValidateTokenAsync(token, parameters);
            try
            {
                if (!validation.IsValid)
                    throw new UnauthorizedAccessException();
            }
            catch (Exception)
            {
            }
            var parts = token.Split('.');
            return Base64UrlEncoder.Decode(parts[1]); // $ Alert
        }

        // BAD: a throw caught within the invalid branch does not reject the result.
        public async Task<string> DecodeAfterCaughtInnerThrow(string token, byte[] key)
        {
            var handler = new JsonWebTokenHandler();
            var parameters = new TokenValidationParameters
            {
                ValidateIssuerSigningKey = true,
                IssuerSigningKey = new SymmetricSecurityKey(key)
            };
            var validation = await handler.ValidateTokenAsync(token, parameters);
            if (!validation.IsValid)
            {
                try
                {
                    throw new UnauthorizedAccessException();
                }
                catch (Exception)
                {
                }
            }
            var parts = token.Split('.');
            return Base64UrlEncoder.Decode(parts[1]); // $ Alert
        }

        // BAD: an unrelated unconditional read must not be paired with an optional check.
        public string DecodeAfterUnrelatedSignatureRead(string token, string expected, bool check)
        {
            var parts = token.Split('.');
            Console.WriteLine(parts[2]);
            if (check && parts[2] != expected)
                throw new UnauthorizedAccessException();
            return Base64UrlEncoder.Decode(parts[1]); // $ Alert
        }

        // BAD: a valid-looking initial result can bypass conditional validation.
        public async Task<string> DecodeAfterOptionalAsyncValidation(string token, byte[] key, bool check)
        {
            var handler = new JsonWebTokenHandler();
            var parameters = new TokenValidationParameters
            {
                ValidateIssuerSigningKey = true,
                IssuerSigningKey = new SymmetricSecurityKey(key)
            };
            var validation = new TokenValidationResult { IsValid = true };
            if (check)
                validation = await handler.ValidateTokenAsync(token, parameters);
            if (!validation.IsValid)
                throw new UnauthorizedAccessException();
            var parts = token.Split('.');
            return Base64UrlEncoder.Decode(parts[1]); // $ Alert
        }

        // BAD: an exception during async validation is caught, leaving the old result.
        public async Task<string> DecodeAfterCaughtAsyncValidation(string token, byte[] key)
        {
            var handler = new JsonWebTokenHandler();
            var parameters = new TokenValidationParameters
            {
                ValidateIssuerSigningKey = true,
                IssuerSigningKey = new SymmetricSecurityKey(key)
            };
            var validation = new TokenValidationResult { IsValid = true };
            try
            {
                validation = await handler.ValidateTokenAsync(token, parameters);
            }
            catch (Exception)
            {
            }
            if (!validation.IsValid)
                throw new UnauthorizedAccessException();
            var parts = token.Split('.');
            return Base64UrlEncoder.Decode(parts[1]); // $ Alert
        }

        // GOOD: not a JWT, the string is not split on '.'.
        public byte[] DecodeSecondField(string csv)
        {
            var fields = csv.Split(',');
            return Convert.FromBase64String(fields[1]);
        }

        // BAD: the signature is read unconditionally, but checking it is optional.
        public string DecodeAfterOptionalComparison(string token, string expected, bool check)
        {
            var parts = token.Split('.');
            var signature = parts[2];
            if (check && signature != expected)
                throw new UnauthorizedAccessException();
            return Base64UrlEncoder.Decode(parts[1]); // $ Alert
        }

        // BAD: the comparison happens after decoding.
        public string DecodeBeforeComparison(string token, string expected)
        {
            var parts = token.Split('.');
            var signature = parts[2];
            var payload = Base64UrlEncoder.Decode(parts[1]); // $ Alert
            if (signature != expected)
                throw new UnauthorizedAccessException();
            return payload;
        }

        // BAD: an unconditional comparison whose result is discarded does not guard the decode.
        public string DecodeAfterIgnoredComparison(string token, string expected)
        {
            var parts = token.Split('.');
            var signature = parts[2];
            _ = signature == expected;
            return Base64UrlEncoder.Decode(parts[1]); // $ Alert
        }

        // BAD: verification is optional despite the unconditional signature read.
        public string DecodeAfterOptionalVerification(string token, byte[] expected, bool check)
        {
            var parts = token.Split('.');
            var signature = Base64UrlEncoder.DecodeBytes(parts[2]);
            if (check && !CryptographicOperations.FixedTimeEquals(expected, signature))
                throw new UnauthorizedAccessException();
            return Base64UrlEncoder.Decode(parts[1]); // $ Alert
        }

        // BAD: a verification result can be ignored.
        public string DecodeAfterIgnoredVerification(string token, byte[] expected)
        {
            var parts = token.Split('.');
            var signature = Base64UrlEncoder.DecodeBytes(parts[2]);
            CryptographicOperations.FixedTimeEquals(expected, signature);
            return Base64UrlEncoder.Decode(parts[1]); // $ Alert
        }

        // BAD: a conditional rejection lets a failed comparison reach the decode.
        public string DecodeAfterConditionalComparisonRejection(string token, string expected, bool reject)
        {
            var parts = token.Split('.');
            var signature = parts[2];
            if (signature != expected && reject)
                throw new UnauthorizedAccessException();
            return Base64UrlEncoder.Decode(parts[1]); // $ Alert
        }

        // BAD: a caught verification failure does not guard the decode.
        public string DecodeAfterCaughtComparison(string token, string expected)
        {
            var parts = token.Split('.');
            var signature = parts[2];
            try
            {
                if (signature != expected)
                    throw new UnauthorizedAccessException();
            }
            catch (Exception)
            {
            }
            return Base64UrlEncoder.Decode(parts[1]); // $ Alert
        }

        // BAD: a rejection caught inside the invalid branch does not guard the decode.
        public string DecodeAfterCaughtInnerComparison(string token, string expected)
        {
            var parts = token.Split('.');
            var signature = parts[2];
            if (signature != expected)
            {
                try
                {
                    throw new UnauthorizedAccessException();
                }
                catch (Exception)
                {
                }
            }
            return Base64UrlEncoder.Decode(parts[1]); // $ Alert
        }

        // GOOD: decode is reached only on the matching comparison edge.
        public string DecodeOnMatchingComparison(string token, string expected)
        {
            var parts = token.Split('.');
            var signature = parts[2];
            if (signature == expected)
                return Base64UrlEncoder.Decode(parts[1]);
            throw new UnauthorizedAccessException();
        }

        // GOOD: a successful verification guards the decode.
        public string DecodeOnSuccessfulVerification(string token, byte[] expected)
        {
            var parts = token.Split('.');
            var signature = Base64UrlEncoder.DecodeBytes(parts[2]);
            if (!CryptographicOperations.FixedTimeEquals(expected, signature))
                return null;
            return Base64UrlEncoder.Decode(parts[1]);
        }

        // BAD: this branch decodes only when the signatures differ.
        public string DecodeOnMismatchingComparison(string token, string expected)
        {
            var parts = token.Split('.');
            var signature = parts[2];
            if (signature != expected)
                return Base64UrlEncoder.Decode(parts[1]); // $ Alert
            return null;
        }

        // BAD: this branch decodes only when verification fails.
        public string DecodeOnFailedVerification(string token, byte[] expected)
        {
            var parts = token.Split('.');
            var signature = Base64UrlEncoder.DecodeBytes(parts[2]);
            if (!CryptographicOperations.FixedTimeEquals(expected, signature))
                return Base64UrlEncoder.Decode(parts[1]); // $ Alert
            return null;
        }

        // BAD: the verifier is called after the decode.
        public string DecodeBeforeVerification(string token, byte[] expected)
        {
            var parts = token.Split('.');
            var signature = Base64UrlEncoder.DecodeBytes(parts[2]);
            var payload = Base64UrlEncoder.Decode(parts[1]); // $ Alert
            if (!CryptographicOperations.FixedTimeEquals(expected, signature))
                throw new UnauthorizedAccessException();
            return payload;
        }
    }
}
