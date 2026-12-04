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

Suppose `Web.config` denies anonymous access to the `Admin` folder. The following route
maps the `orders` URL, which is outside that folder, to `~/Admin/Orders.aspx`. Because the
physical page's authorization is not checked, unauthenticated users can reach the page
through the route:

```csharp
routes.MapPageRoute("orders", "orders", "~/Admin/Orders.aspx", checkPhysicalUrlAccess: false); // BAD
```

Remove the argument, or set it to `true`, so the physical page's authorization rules apply
to the route:

```csharp
routes.MapPageRoute("orders", "orders", "~/Admin/Orders.aspx"); // GOOD
```

## References

- Microsoft Learn: [RouteCollection.MapPageRoute Method](https://learn.microsoft.com/en-us/dotnet/api/system.web.routing.routecollection.mappageroute).
- Common Weakness Enumeration: [CWE-862](https://cwe.mitre.org/data/definitions/862.html).
