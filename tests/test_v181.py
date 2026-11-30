"""1.8.1: Exhibit 21 documents without tables (fixed-layout pages that place
every cell in its own positioned <div>) yield their subsidiary names, and the
SEC's SGML wrapper (<FILENAME> ...) never does."""

from domainfinder.sources.edgar import subsidiary_names

SPACER = '<div style="display:inline-block;width:5px;white-space:pre"> </div>'

FIXED_LAYOUT = f"""<DOCUMENT>
<TYPE>EX-21
<SEQUENCE>3
<FILENAME>zdp2026x10kex21.htm
<DESCRIPTION>EX-21
<TEXT>
<html><head><title>zdp2026x10kex21</title></head><body>
<div id="Page1" style="position:relative">
<div style="position:absolute;top:57px;">Exhibit{SPACER}21 </div>
<div style="position:absolute;top:80px;">Subsidiaries{SPACER}of Zyntara{SPACER}Data Processing, Inc.</div>
<div style="position:absolute;top:156px;">Name of Subsidiary</div>
<div style="position:absolute;top:156px;">Place of Incorporation</div>
<div style="position:absolute;top:202px;">Zyntara{SPACER}Payments,{SPACER}LLC </div>
<div style="position:absolute;top:202px;">Georgia </div>
<div style="position:absolute;top:202px;">100% </div>
<div style="position:absolute;top:224px;">Northwind Card Services, Inc. </div>
<div style="position:absolute;top:224px;">Delaware </div>
<div style="position:absolute;top:224px;">51% </div>
</div><script src="/x.js"></script></body></html>
</TEXT>
</DOCUMENT>"""


def test_fixed_layout_exhibit_yields_its_names():
    assert subsidiary_names(FIXED_LAYOUT) == ["Zyntara Payments, LLC", "Northwind Card Services, Inc."]


def test_sgml_wrapper_fields_are_not_names():
    names = subsidiary_names(FIXED_LAYOUT)
    assert not any("ex21" in n.lower() or n.startswith("EX-") for n in names)


def test_table_exhibits_are_unchanged():
    doc = ("<DOCUMENT><TYPE>EX-21<FILENAME>ex21.htm<TEXT><table>"
           "<tr><td>Name</td><td>Jurisdiction</td></tr>"
           "<tr><td>Zyntara Payments</td><td>Delaware</td></tr>"
           "<tr><td>ZDP Europe B.V.</td><td>Netherlands</td></tr></table></TEXT></DOCUMENT>")
    assert subsidiary_names(doc) == ["Zyntara Payments", "ZDP Europe B.V."]
