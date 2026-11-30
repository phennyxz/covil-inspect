/* SPDX-License-Identifier: MIT; synthetic control-only rule, never production rules. */
rule COVIL_CONTROL_007_MARKER
{
  strings:
    $marker = "COVIL_YARA_CONTROL_MARKER_007"
  condition:
    $marker
}
