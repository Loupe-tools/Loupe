<?xml version="1.0" encoding="UTF-8"?>
<!-- Inert example: the shape of a SquiblyTwo stylesheet (T1220), as run by
     `wmic os get /format:"<url>"` or msxsl.exe. The script only builds a string. -->
<xsl:stylesheet version="1.0"
    xmlns:xsl="http://www.w3.org/1999/XSL/Transform"
    xmlns:msxsl="urn:schemas-microsoft-com:xslt"
    xmlns:user="urn:loupe-example">
  <xsl:import href="http://cdn.example.invalid/styles/base.xsl"/>
  <msxsl:script language="JScript" implements-prefix="user">
    <![CDATA[
      function run() {
        var shell = new ActiveXObject("WScript.Shell");
        var cmd = "cmd.exe /c echo loupe-example";
        return cmd;
      }
    ]]>
  </msxsl:script>
  <xsl:template match="/">
    <xsl:value-of select="user:run()"/>
    <xsl:value-of select="document('http://cdn.example.invalid/data/lookup.xml')/root/item"/>
  </xsl:template>
</xsl:stylesheet>
