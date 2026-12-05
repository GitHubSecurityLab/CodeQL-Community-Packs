# Credential and sensitive data exposure

## Overview

Passwords, token signing keys and payment-card numbers must be protected whenever they are
transmitted, rendered, logged or stored. This query reports several patterns that the standard
`cs/cleartext-storage-of-sensitive-information`, `cs/exposure-of-sensitive-information`,
`cs/hardcoded-credentials` and `cs/hard-coded-symmetric-encryption-key` queries do not cover:

| CWE | Pattern |
| --- | --- |
| CWE-523 | Generated HTML containing a password input in a form whose `action` is an `http://` URL. |
| CWE-598 | Generated HTML containing a password input in a form submitted with `method="get"`. |
| CWE-200 | A stored credential written to the `Text`/`Value` of a Web Forms control that is not in password mode. |
| CWE-200 | A Razor view that renders a credential or payment-card property with `@Model.Password`, `Html.DisplayFor`, `Html.TextBoxFor`, `Html.EditorFor` or `<input asp-for="Password">` without `type="password"`. |
| CWE-256 | A model-bound entity whose password property is persisted through Entity Framework (`Add`/`Update`) without first being replaced, for example by a hash. |
| CWE-256 | A plaintext password (or a hard-coded literal) bound to the password parameter of an `INSERT`/`UPDATE` command. |
| CWE-256 | A connection password read from a plaintext file (`File.ReadAll*` and similar) and used in a connection string or `NetworkCredential`. |
| CWE-256, CWE-315 | A password that is only Base64- or otherwise reversibly encoded before being stored in a database, file or cookie. |
| CWE-257 | A password encrypted with a reversible cipher (`CryptoStream`, `ICryptoTransform`, `SymmetricAlgorithm.Encrypt*`) instead of being hashed. |
| CWE-257 | A password column read from a `DataRow`/data reader that is Base64-decoded or decrypted back to plaintext. |
| CWE-532, CWE-535 | A password, a connection string containing a password, or an object whose `ToString()` includes a password property, written to a log (`ILogger`, `Trace`, `Console`, log4net, NLog, Serilog); also reports Entity Framework sensitive-data logging when enabled. |
| CWE-615 | A password included in an HTML comment written to an HTTP response. |
| CWE-798 | A hard-coded string or byte array used as the key of a `SymmetricSecurityKey` that signs tokens. |
| CWE-312 | A payment-card number persisted unencrypted in an Entity Framework entity or an XML file. |
| CWE-319 | A password sent over a raw `TcpClient`/`NetworkStream` (directly or through a `StreamWriter`/`BinaryWriter`) or `Socket.Send` without TLS (`SslStream`). |
| CWE-916 | A password hashed using MD5. |

HTML form matching examines each form in literal writes to the same response within a
basic block, stopping at the next form boundary. An omitted form method defaults to GET.

## Recommendation

* Store passwords with an adaptive, salted one-way hash such as PBKDF2 (`Rfc2898DeriveBytes`),
  bcrypt or Argon2. Never encode or encrypt them reversibly.
* Never send credentials back to the client: exclude them from view models, render password
  inputs with `type="password"` and keep them out of `ToString()` overrides used for logging.
* Only submit credentials to `https://` endpoints.
* Load signing keys from a secret store or configuration, not from source code.
* Encrypt or tokenize payment-card data and store only a masked number where possible.
* Use a salted, adaptive password hash rather than MD5.

## Example

The following controller stores the bound password unchanged and logs it via `ToString()`:

```csharp
public class User
{
    public string Username { get; set; }
    public string Password { get; set; }
    public override string ToString() => $"{Username}:{Password}";
}

[HttpPost]
public async Task<IActionResult> Edit([Bind("Id,Username,Password")] User user)
{
    _logger.LogInformation("Editing " + user);  // BAD: logs the password
    _context.Update(user);                      // BAD: persists the plaintext password
    await _context.SaveChangesAsync();
    return RedirectToAction("Index");
}
```

Hash the password before persisting it, and exclude it from the string representation:

```csharp
public override string ToString() => Username;

[HttpPost]
public async Task<IActionResult> Edit([Bind("Id,Username,Password")] User user)
{
    _logger.LogInformation("Editing " + user);
    user.Password = _hasher.HashPassword(user, user.Password);
    _context.Update(user);
    await _context.SaveChangesAsync();
    return RedirectToAction("Index");
}
```

## Limitations

Razor views are analyzed through the C# code that the Razor source generator produces, which is
available in databases created with `--build-mode=none` or from a build that runs the Razor
generator. Names are matched heuristically (for example `Password`, `Pwd`, `CreditCardNumber`),
so credentials stored under unusual names are not detected.

Entity Framework protection suppression requires a protecting assignment that dominates
the persistence operation with no intervening password write. Separate protective assignments
on different branches are conservatively reported. Copying another object's password does
not establish that the value is protected.

SQL parameter matching distinguishes the write portion from a trailing `WHERE` predicate
using literal SQL text, not a complete SQL parser. Dynamically assembled or complex SQL
can require manual review. Attaching an entity without marking changes is not a storage sink.

The query does not infer that an ASP.NET application lacks HTTPS enforcement based only on
missing middleware, since TLS may be enforced by a reverse proxy or hosting platform. It does not
classify arbitrary request data as sensitive for generic file or Windows registry writes, and it
does not report disclosure of non-credential environment variables such as `PATH`.

## References

* OWASP: [Password Storage Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Password_Storage_Cheat_Sheet.html).
* OWASP: [Logging Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Logging_Cheat_Sheet.html).
* Common Weakness Enumeration: [CWE-200](https://cwe.mitre.org/data/definitions/200.html),
  [CWE-256](https://cwe.mitre.org/data/definitions/256.html),
  [CWE-257](https://cwe.mitre.org/data/definitions/257.html),
  [CWE-312](https://cwe.mitre.org/data/definitions/312.html),
  [CWE-315](https://cwe.mitre.org/data/definitions/315.html),
  [CWE-319](https://cwe.mitre.org/data/definitions/319.html),
  [CWE-523](https://cwe.mitre.org/data/definitions/523.html),
  [CWE-535](https://cwe.mitre.org/data/definitions/535.html),
  [CWE-532](https://cwe.mitre.org/data/definitions/532.html),
  [CWE-598](https://cwe.mitre.org/data/definitions/598.html),
  [CWE-615](https://cwe.mitre.org/data/definitions/615.html),
  [CWE-798](https://cwe.mitre.org/data/definitions/798.html),
  [CWE-916](https://cwe.mitre.org/data/definitions/916.html).
