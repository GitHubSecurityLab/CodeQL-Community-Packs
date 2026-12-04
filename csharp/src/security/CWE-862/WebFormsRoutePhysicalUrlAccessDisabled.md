# Web Forms route bypasses physical URL authorization

## Overview

`RouteCollection.MapPageRoute` checks authorization for the physical page mapped to a
route by default. Setting `checkPhysicalUrlAccess` to `false` bypasses that check, so a
route can expose a page that would otherwise be protected by its physical URL's
authorization rules.

## Recommendation

Keep `checkPhysicalUrlAccess` enabled unless the application performs equivalent
authorization checks for every route to the page.

## Example

The following route lets unauthenticated users reach `~/Admin/Orders.aspx` through the
`admin/orders` URL, even if `Web.config` denies anonymous access to the `Admin` folder:

```csharp
routes.MapPageRoute("orders", "admin/orders", "~/Admin/Orders.aspx", checkPhysicalUrlAccess: false); // BAD
```

Remove the argument, or set it to `true`, so the physical URL's authorization rules apply:

```csharp
routes.MapPageRoute("orders", "admin/orders", "~/Admin/Orders.aspx"); // GOOD
```

## References

- Microsoft Learn: [RouteCollection.MapPageRoute Method](https://learn.microsoft.com/en-us/dotnet/api/system.web.routing.routecollection.mappageroute).
- Common Weakness Enumeration: [CWE-862](https://cwe.mitre.org/data/definitions/862.html).
