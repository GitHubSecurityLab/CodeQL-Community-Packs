/**
 * @kind test-postprocess
 */

private import csharp as CS
private import codeql.util.test.InlineExpectationsTest as T

// Keep dependency resolution rooted in this test pack, including in CI.
private module CSharpComments implements T::InlineExpectationsTestSig {
  class Location = CS::Location;

  class ExpectationComment extends CS::SinglelineComment {
    string getContents() { result = this.getText() }
  }

  string getRelativeUrl(Location location) {
    result =
      location.getFile().getRelativePath() + ":" + location.getStartLine() + ":" +
        location.getStartColumn() + ":" + location.getEndLine() + ":" + location.getEndColumn()
  }
}

import T::TestPostProcessing
import T::TestPostProcessing::Make<CSharpComments>
