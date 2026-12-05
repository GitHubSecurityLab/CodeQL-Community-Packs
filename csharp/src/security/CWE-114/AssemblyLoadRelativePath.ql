/**
 * @name File-like assembly identity or relative assembly path
 * @description Passing a file-like name to an identity-based assembly loader may indicate a
 *              mistaken assumption about which assembly is loaded, while a path that is not
 *              fully qualified depends on the current directory or drive.
 * @kind problem
 * @problem.severity warning
 * @security-severity 7.3
 * @precision medium
 * @id githubsecuritylab/cs/assembly-load-relative-path
 * @tags security
 *       experimental
 *       external/cwe/cwe-426
 *       external/cwe/cwe-114
 */

/*
 * MIT License
 *
 * Copyright (c) 2025 GitHub, Inc.
 *
 * Permission is hereby granted, free of charge, to any person obtaining a copy
 * of this software and associated documentation files (the "Software"), to deal
 * in the Software without restriction, including without limitation the rights
 * to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
 * copies of the Software, and to permit persons to whom the Software is
 * furnished to do so, subject to the following conditions:
 *
 * The above copyright notice and this permission notice shall be included in all
 * copies or substantial portions of the Software.
 *
 * THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
 * IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
 * FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
 * AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
 * LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
 * OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
 * SOFTWARE.
 */

import csharp

/** Holds if `path` is an absolute Windows drive, UNC or POSIX path. */
bindingset[path]
predicate isAbsolutePath(string path) { path.regexpMatch("(?s)([A-Za-z]:[\\\\/]|/|\\\\\\\\).*") }

/** Holds if `path` is an absolute URI that a loader may treat as a codebase. */
bindingset[path]
private predicate isAbsoluteUri(string path) {
  path.regexpMatch("(?is)([a-z][a-z0-9+.-]*://|file:/).*")
}

/** Holds if `name` looks like a file name, despite being interpreted as an assembly identity. */
bindingset[name]
predicate isAssemblyFileName(string name) { name.regexpMatch("(?is).*\\.(dll|exe)") }

/** Gets an alert message that distinguishes identity-based and path-based loaders. */
bindingset[name, value]
private predicate getAlertMessage(string name, string value, string message) {
  name = "Load" and
  message =
    "Assembly '" + value + "' is passed to " + name +
      " as an assembly identity, not a file path. It may fail or resolve to an unexpected assembly through the assembly search paths."
  or
  name = "LoadWithPartialName" and
  message =
    "Assembly '" + value + "' is passed to " + name +
      " as an assembly identity, not a file path. It may resolve to an assembly found through the assembly search paths."
  or
  name = ["LoadFrom", "UnsafeLoadFrom"] and
  message =
    "Assembly '" + value + "' is loaded with " + name +
      " using a path that depends on the current directory or drive, which may be attacker-controlled."
}

/** Gets a constant string value that reaches `e`, either directly or through local data flow. */
string getAConstantValue(Expr e) {
  result = e.getValue() and e.getType() instanceof StringType
  or
  exists(Expr constant |
    constant.getType() instanceof StringType and
    DataFlow::localExprFlow(constant, e) and
    result = constant.getValue()
  )
}

from MethodCall mc, Method m, string name, string value, string message
where
  m = mc.getTarget() and
  m.getDeclaringType().hasFullyQualifiedName("System.Reflection", "Assembly") and
  name = m.getName() and
  m.getParameter(0).getType() instanceof StringType and
  value = getAConstantValue(mc.getArgument(0)) and
  (
    // `Load` and `LoadWithPartialName` accept an assembly identity, not a file path.
    name = ["Load", "LoadWithPartialName"] and isAssemblyFileName(value)
    or
    // `LoadFrom` and `UnsafeLoadFrom` can depend on the current directory or drive.
    name = ["LoadFrom", "UnsafeLoadFrom"] and
    not isAbsolutePath(value) and
    not isAbsoluteUri(value)
  ) and
  getAlertMessage(name, value, message)
select mc, message
