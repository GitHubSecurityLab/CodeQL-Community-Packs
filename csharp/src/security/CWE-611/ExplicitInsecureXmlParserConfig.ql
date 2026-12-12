/**
 * @name XML parser explicitly configured to resolve external entities
 * @description An XML parser that is explicitly configured to process DTDs and to use an
 *              unrestricted `XmlResolver` resolves external entities, which allows local file
 *              disclosure and server-side request forgery (XXE) if the XML is attacker-controlled.
 * @kind problem
 * @problem.severity warning
 * @security-severity 9.1
 * @precision medium
 * @id githubsecuritylab/cs/explicit-insecure-dtd-resolver
 * @tags security
 *       experimental
 *       external/cwe/cwe-611
 *       external/cwe/cwe-827
 */

import csharp
import semmle.code.csharp.dataflow.SSA

/** Holds if `e` is a value for `XmlResolver` that does not restrict external entity resolution. */
predicate isUnrestrictedResolver(Expr e) {
  exists(Expr value |
    DataFlow::localExprFlow(value, e) and
    not value instanceof LocalVariableAccess and
    not value instanceof Cast and
    not value instanceof ConditionalExpr and
    not value instanceof NullLiteral and
    not value instanceof DefaultValueExpr and
    not value.getType().(RefType).hasFullyQualifiedName("System.Xml", "XmlSecureResolver") and
    value.getType().(RefType).getABaseType*().hasFullyQualifiedName("System.Xml", "XmlResolver")
  )
}

/** Holds if `e` is a non-nullable value expression, possibly lifted to a nullable type. */
private predicate nonNullValue(Expr e) {
  e.getType() instanceof ValueType and
  not e.getType() instanceof NullableType and
  not e instanceof SuppressNullableWarningExpr
  or
  not e instanceof AsExpr and
  e.getType().(NullableType).getUnderlyingType() = e.(Cast).getExpr().getType() and
  nonNullValue(e.(Cast).getExpr())
}

/** Relates a local read to expressions assigned to its SSA definitions. */
private predicate nonNullOriginStep(Expr read, Expr value) {
  exists(SsaDefinition def |
    def.getARead() = read and
    value = def.getAnUltimateDefinition().(SsaExplicitWrite).getValue()
  )
}

/** Holds if the value of `e` is known to be non-null. */
private predicate definitelyNonNull(Expr e) {
  exists(Expr value | nonNullOriginStep*(e, value) and nonNullValue(value)) and
  not exists(Expr read |
    nonNullOriginStep*(e, read) and
    not nonNullValue(read) and
    (
      not exists(SsaDefinition def | def.getARead() = read)
      or
      exists(SsaDefinition def |
        def.getARead() = read and
        not forex(SsaDefinition origin | origin = def.getAnUltimateDefinition() |
          exists(origin.(SsaExplicitWrite).getValue())
        )
      )
    )
  )
}

/** A local flow step that respects coalescing fallback reachability. */
private predicate dtdFlowStep(DataFlow::Node source, DataFlow::Node sink) {
  DataFlow::localFlowStep(source, sink) and
  not sink.asExpr() instanceof NullCoalescingExpr
  or
  exists(NullCoalescingExpr coalesce |
    sink.asExpr() = coalesce and
    (
      source.asExpr() = coalesce.getLeftOperand()
      or
      not definitelyNonNull(coalesce.getLeftOperand()) and
      source.asExpr() = coalesce.getRightOperand()
    )
  )
}

/** Holds if `value` can contribute to a DTD configuration expression `e`. */
private predicate dtdValueFlow(Expr value, Expr e) {
  dtdFlowStep*(DataFlow::exprNode(value), DataFlow::exprNode(e))
}

/** Holds if `e` is a value for `DtdProcessing` that enables DTD processing. */
predicate isDtdParse(Expr e) {
  exists(Expr value |
    dtdValueFlow(value, e) and
    value.getType().(Enum).hasFullyQualifiedName("System.Xml", "DtdProcessing") and
    (
      value.(FieldAccess).getTarget().(EnumConstant).hasName("Parse")
      or
      value.getIntValue() = 2
    )
  )
}

private predicate isBoolValue(Expr e, boolean b) {
  exists(Expr value |
    dtdValueFlow(value, e) and
    value.getType() instanceof BoolType and
    value.getValue() = b.toString()
  )
}

private predicate isDtdEnabled(Expr e) { isDtdParse(e) or isBoolValue(e, false) }

/** Holds if a DTD value can also originate in an unknown value. */
private predicate isDtdUnknown(Expr e) {
  exists(Expr value |
    dtdValueFlow(value, e) and
    (
      value.getType() instanceof BoolType
      or
      value.getType().(Enum).hasFullyQualifiedName("System.Xml", "DtdProcessing")
      or
      value.getType().(NullableType).getUnderlyingType() instanceof BoolType
      or
      value
          .getType()
          .(NullableType)
          .getUnderlyingType()
          .(Enum)
          .hasFullyQualifiedName("System.Xml", "DtdProcessing")
    ) and
    not value.hasValue() and
    not value instanceof LocalVariableAccess and
    (
      not value instanceof Cast
      or
      value.(Cast).getSourceType() instanceof IntegralType
      or
      value.(Cast).getSourceType().(NullableType).getUnderlyingType() instanceof IntegralType
      or
      value.(Cast).getSourceType().hasFullyQualifiedName("System", "Object")
    ) and
    not value instanceof ConditionalExpr and
    not value instanceof NullCoalescingExpr and
    not value instanceof NullLiteral and
    not value instanceof DefaultValueExpr and
    not value.(FieldAccess).getTarget() instanceof EnumConstant
  )
}

/** Holds if `e` is a value for `DtdProcessing` or `ProhibitDtd` that disables DTD processing. */
predicate isDtdDisabled(Expr e) {
  exists(Expr value |
    dtdValueFlow(value, e) and
    value.getType().(Enum).hasFullyQualifiedName("System.Xml", "DtdProcessing") and
    (
      value.(FieldAccess).getTarget().(EnumConstant).hasName(["Prohibit", "Ignore"])
      or
      value.getIntValue() = [0, 1]
    )
  )
  or
  exists(DefaultValueExpr value |
    dtdValueFlow(value, e) and
    value.getType().(Enum).hasFullyQualifiedName("System.Xml", "DtdProcessing")
  )
  or
  isBoolValue(e, true)
}

/** An object creation of `XmlReaderSettings` or `XmlTextReader`, whose properties configure a parser. */
class XmlParserConfigCreation extends ObjectCreation {
  XmlParserConfigCreation() {
    this.getObjectType().hasFullyQualifiedName("System.Xml", ["XmlReaderSettings", "XmlTextReader"])
  }
}

/** Holds if `write` assigns `prop` on the object created by `create`. */
private predicate writesProperty(XmlParserConfigCreation create, string prop, AssignExpr write) {
  exists(MemberInitializer init |
    init = write and
    init = create.getInitializer().(ObjectInitializer).getAMemberInitializer() and
    init.getLeftOperand().(PropertyAccess).getTarget().hasName(prop)
  )
  or
  exists(PropertyAccess access |
    access = write.getLeftOperand() and
    DataFlow::localExprFlow(create, access.getQualifier()) and
    access.getTarget().hasName(prop)
  )
}

/** Holds if `write` assigns one of the properties that control DTD processing. */
private predicate writesDtdProperty(XmlParserConfigCreation create, AssignExpr write) {
  writesProperty(create, ["DtdProcessing", "ProhibitDtd"], write)
}

/** Holds if `write` changes the resolver or the combined DTD configuration. */
private predicate writesConfigProperty(XmlParserConfigCreation create, string prop, AssignExpr write) {
  prop = "XmlResolver" and writesProperty(create, prop, write)
  or
  prop = "DtdProcessing" and writesDtdProperty(create, write)
}

/** A node reached by a property value before it is overwritten or the object is recreated. */
private ControlFlowNode valueReaches(
  XmlParserConfigCreation create, string prop, ControlFlowElement write
) {
  (
    writesConfigProperty(create, prop, write)
    or
    prop = "DtdProcessing" and write = create
  ) and
  (
    result = write.getControlFlowNode().getASuccessor()
    or
    exists(ControlFlowNode previous |
      previous = valueReaches(create, prop, write) and
      previous != create.getControlFlowNode() and
      not exists(AssignExpr later |
        writesConfigProperty(create, prop, later) and
        previous = later.getControlFlowNode()
      ) and
      result = previous.getASuccessor()
    )
  )
}

/**
 * Gets a value assigned to property `prop` of the object created by `create` that is not
 * overwritten before `end`.
 */
Expr getAValueForProp(XmlParserConfigCreation create, string prop, ControlFlowElement end) {
  exists(AssignExpr write |
    prop = "XmlResolver" and
    valueReaches(create, prop, write) = end.getControlFlowNode() and
    result = write.getRightOperand()
  )
}

/**
 * Gets a value assigned to `DtdProcessing` or `ProhibitDtd` of the object created by `create`
 * that is not overwritten by either property before `end`.
 */
Expr getAValueForDtdProp(XmlParserConfigCreation create, ControlFlowElement end) {
  exists(AssignExpr write |
    valueReaches(create, "DtdProcessing", write) = end.getControlFlowNode() and
    result = write.getRightOperand()
  )
}

/**
 * Gets a point at which the configuration of `create` is observed: a call to `XmlReader.Create`
 * in the same callable, or a return of the object created by `create`.
 */
private ControlFlowElement getAConfigurationEnd(XmlParserConfigCreation create) {
  result.(XmlReaderCreateCall).getEnclosingCallable() = create.getEnclosingCallable()
  or
  exists(ReturnStmt ret |
    ret.getEnclosingCallable() = create.getEnclosingCallable() and
    DataFlow::localExprFlow(create, ret.getExpr()) and
    result = ret
  )
}

/** Holds if `settings` explicitly enables DTD processing and an unrestricted resolver at `end`. */
predicate insecureSettings(
  XmlParserConfigCreation settings, ControlFlowElement end, Expr dtd, Expr resolver
) {
  settings.getObjectType().hasFullyQualifiedName("System.Xml", "XmlReaderSettings") and
  end = getAConfigurationEnd(settings) and
  resolver = getAValueForProp(settings, "XmlResolver", end) and
  isUnrestrictedResolver(resolver) and
  dtd = getAValueForDtdProp(settings, end) and
  isDtdEnabled(dtd)
}

/**
 * Holds if `settings` is insecure with `resolver` when `create` uses it: at `create` itself when
 * both are in the same callable, otherwise where `settings` is returned.
 */
predicate insecureSettingsAt(
  XmlParserConfigCreation settings, XmlReaderCreateCall create, Expr resolver
) {
  exists(ControlFlowElement end | insecureSettings(settings, end, _, resolver) |
    end = create
    or
    end instanceof ReturnStmt and
    create.getEnclosingCallable() != settings.getEnclosingCallable()
  )
}

/** A call to `XmlReader.Create` that reads XML with the given settings. */
class XmlReaderCreateCall extends MethodCall {
  XmlReaderCreateCall() {
    this.getTarget().hasFullyQualifiedName("System.Xml", "XmlReader", "Create") and
    // A wrapped reader keeps the DTD processing of the reader it wraps.
    not this.getArgument(0)
        .getType()
        .(RefType)
        .getABaseType*()
        .hasFullyQualifiedName("System.Xml", "XmlReader")
  }

  /** Gets the `XmlReaderSettings` argument of this call. */
  Expr getSettingsArgument() {
    result = this.getAnArgument() and
    result.getType().(RefType).hasFullyQualifiedName("System.Xml", "XmlReaderSettings")
  }
}

module InsecureSettingsConfig implements DataFlow::ConfigSig {
  predicate isSource(DataFlow::Node source) { insecureSettings(source.asExpr(), _, _, _) }

  predicate isSink(DataFlow::Node sink) {
    sink.asExpr() = any(XmlReaderCreateCall create).getSettingsArgument()
  }
}

module InsecureSettingsFlow = DataFlow::Global<InsecureSettingsConfig>;

from Call parser, Expr resolver, string kind
where
  exists(XmlParserConfigCreation settings, XmlReaderCreateCall create |
    create = parser and
    insecureSettingsAt(settings, create, resolver) and
    InsecureSettingsFlow::flow(DataFlow::exprNode(settings),
      DataFlow::exprNode(create.getSettingsArgument())) and
    kind = "XmlReaderSettings with DTD processing enabled"
  )
  or
  // `XmlTextReader` processes DTDs by default, so an unrestricted resolver is enough
  // unless DTD processing is explicitly disabled.
  parser.(ObjectCreation).getObjectType().hasFullyQualifiedName("System.Xml", "XmlTextReader") and
  exists(MethodCall read |
    DataFlow::localExprFlow(parser, read.getQualifier()) and
    read.getTarget().getName() in ["Read", "ReadAsync"] and
    resolver = getAValueForProp(parser, "XmlResolver", read) and
    isUnrestrictedResolver(resolver) and
    (
      valueReaches(parser, "DtdProcessing", parser) = read.getControlFlowNode()
      or
      exists(Expr dtd |
        dtd = getAValueForDtdProp(parser, read) and
        (not isDtdDisabled(dtd) or isDtdEnabled(dtd) or isDtdUnknown(dtd))
      )
    ) and
    kind = "XmlTextReader with DTD processing enabled"
  )
select parser, "This XML parser resolves external entities: " + kind + " and an unrestricted $@.",
  resolver, "XmlResolver"
