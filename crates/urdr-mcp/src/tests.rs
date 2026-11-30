//! Every word the model reads about the tools, in one snapshot: a change to
//! a description, a hint, a parameter or the instructions shows in review.

use std::fmt::Write as _;

use super::*;

#[test]
fn what_the_model_reads_about_the_tools() {
    let mut tools = Server::tool_router().list_all();
    tools.sort_by(|a, b| a.name.cmp(&b.name));
    let mut out = String::new();
    for tool in tools {
        writeln!(out, "## {}\n", tool.name).unwrap();
        writeln!(out, "{}\n", tool.description.as_deref().unwrap_or_default()).unwrap();
        let hints = serde_json::to_string(&tool.annotations).unwrap();
        writeln!(out, "annotations: {hints}\n").unwrap();
        let input = serde_json::to_string_pretty(&*tool.input_schema).unwrap();
        writeln!(out, "input: {input}\n").unwrap();
    }
    writeln!(out, "## instructions\n\n{INSTRUCTIONS}").unwrap();
    insta::assert_snapshot!(out);
}
