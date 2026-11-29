#[cfg(test)]
mod tests {
    use super::*;

    /// Ladder violations for a RISC-V listing under counted-loop acceptance.
    fn riscv_ladder(listing: &str, allowance: usize) -> Vec<u64> {
        let blocks = split_blocks(listing);
        let block = &blocks[0];
        let patterns =
            Patterns::new(crate::host::isa::RISCV_FORBIDDEN, &[], &[], &[], &[]).unwrap();
        let loops = Some(LoopIsa::RiscV);
        let (found, accepted) = split_counted(block, scan_block(block, &patterns, false), loops);
        ladder_violations(block, found, &accepted, allowance, loops)
            .iter()
            .map(|v| v.offset)
            .collect()
    }

    /// A counted ladder loop: `a0` counts down by one to zero.
    fn counted_ladder(body: &str) -> std::string::String {
        std::format!(
            "<ct_fix__x>:\n\
            \x20 00:\tli\ta0, 0x40\n\
            \x20 04:\tlw\ta2, 0x0(a1)\n\
            {body}\
            \x20 20:\taddi\ta0, a0, -0x1\n\
            \x20 24:\tbnez\ta0, 0x4 <ct_fix__x+0x4>\n\
            \x20 28:\tret\n"
        )
    }

    #[test]
    fn counted_ladder_loop_alone_passes() {
        // Passing with no allowance shows the model accepts the back edge.
        assert_eq!(riscv_ladder(&counted_ladder(""), 0), [0u64; 0]);
    }

    #[test]
    fn counted_ladder_does_not_free_the_allowance_for_a_body_branch() {
        let listing = counted_ladder(
            "\x20 08:\tbeqz\ta2, 0x10 <ct_fix__x+0x10>\n\
            \x20 0c:\txor\ta3, a3, a2\n",
        );
        assert_eq!(riscv_ladder(&listing, 1), [0x8]);
    }

    #[test]
    fn counted_ladder_does_not_free_the_allowance_for_an_early_exit() {
        let listing = counted_ladder("\x20 08:\tbnez\ta2, 0x28 <ct_fix__x+0x28>\n");
        assert_eq!(riscv_ladder(&listing, 1), [0x8]);
    }

    /// A counted ladder loop on `a0`, preceded by `guard`, which jumps past it.
    fn guarded_counted_ladder(guard: &str) -> std::string::String {
        std::format!(
            "<ct_fix__x>:\n\
            \x20 00:\tli\ta0, 0x40\n\
            \x20 04:\tlw\ta2, 0x0(a1)\n\
            \x20 08:\t{guard}, 0x1c <ct_fix__x+0x1c>\n\
            \x20 0c:\tlw\ta3, 0x4(a1)\n\
            \x20 10:\txor\ta4, a4, a3\n\
            \x20 14:\taddi\ta0, a0, -0x1\n\
            \x20 18:\tbnez\ta0, 0xc <ct_fix__x+0xc>\n\
            \x20 1c:\tret\n"
        )
    }

    #[test]
    fn guard_on_the_counted_loop_counter_passes() {
        assert_eq!(riscv_ladder(&guarded_counted_ladder("beqz\ta0"), 1), [0u64; 0]);
    }

    #[test]
    fn guard_on_a_loaded_value_before_a_counted_loop_is_rejected() {
        assert_eq!(riscv_ladder(&guarded_counted_ladder("beqz\ta2"), 1), [0x8]);
    }

    #[test]
    fn guard_on_a_register_reloaded_as_the_counter_is_rejected() {
        // The guard tests `a0` while it holds a loaded value; `a0` only
        // becomes the counter afterwards.
        let listing = "<ct_fix__x>:\n\
            \x20 00:\tlw\ta0, 0x0(a1)\n\
            \x20 04:\tbeqz\ta0, 0x1c <ct_fix__x+0x1c>\n\
            \x20 08:\tli\ta0, 0x40\n\
            \x20 0c:\tlw\ta3, 0x4(a1)\n\
            \x20 10:\txor\ta4, a4, a3\n\
            \x20 14:\taddi\ta0, a0, -0x1\n\
            \x20 18:\tbnez\ta0, 0xc <ct_fix__x+0xc>\n\
            \x20 1c:\tret\n";
        assert_eq!(riscv_ladder(listing, 1), [0x4]);
    }

    #[test]
    fn flag_guard_on_a_register_reloaded_before_the_branch_is_rejected() {
        // `cmp` reads the loaded `r0`; `movw` then reloads it as the counter
        // without touching the flags, so the branch decides on the old value.
        let listing = "<ct_fix__x>:\n\
            \x20 00:\tldr\tr0, [r1]\n\
            \x20 02:\tcmp\tr0, #0x0\n\
            \x20 04:\tmovw\tr0, #0x40\n\
            \x20 08:\tbeq\t0x12 <ct_fix__x+0x12> @ imm = #0x6\n\
            \x20 0a:\tldr\tr3, [r1, #0x4]\n\
            \x20 0c:\teors\tr4, r3\n\
            \x20 0e:\tsubs\tr0, #0x1\n\
            \x20 10:\tbne\t0xa <ct_fix__x+0xa> @ imm = #-0xa\n\
            \x20 12:\tbx\tlr\n";
        let blocks = split_blocks(listing);
        let block = &blocks[0];
        let patterns =
            Patterns::new(crate::host::isa::THUMB_FORBIDDEN, &[], &[], &[], &[]).unwrap();
        let loops = Some(LoopIsa::Thumb);
        let (found, accepted) = split_counted(block, scan_block(block, &patterns, true), loops);
        // The back edge is accepted as counted, so only the guard remains.
        assert_eq!(accepted, [0x10]);
        let violations: Vec<u64> = ladder_violations(block, found, &accepted, 1, loops)
            .iter()
            .map(|v| v.offset)
            .collect();
        assert_eq!(violations, [0x8]);
    }

    #[test]
    fn allowance_covers_an_uncounted_back_edge_and_zero_trip_guard() {
        // The back edge tests a loaded bound, so the model does not accept it.
        let listing = "<ct_fix__x>:\n\
            \x20 00:\tlw\ta0, 0x0(a1)\n\
            \x20 04:\tbeqz\ta0, 0x14 <ct_fix__x+0x14>\n\
            \x20 08:\tlw\ta2, 0x4(a1)\n\
            \x20 0c:\tsrl\ta0, a0, a2\n\
            \x20 10:\tbnez\ta0, 0x8 <ct_fix__x+0x8>\n\
            \x20 14:\tret\n";
        assert_eq!(riscv_ladder(listing, 2), [0u64; 0]);
        assert_eq!(riscv_ladder(listing, 1), [0x10]);
        let with_body = listing.replace(
            "\x20 0c:\tsrl\ta0, a0, a2\n",
            "\x20 0c:\tbeqz\ta2, 0x10 <ct_fix__x+0x10>\n\x20 0e:\tsrl\ta0, a0, a2\n",
        );
        assert_eq!(riscv_ladder(&with_body, 2), [0xc]);
    }
    #[test]
    fn thumb_it_does_not_mask_a_conditional_branch() {
        let blocks = split_blocks("<ct_fix__x>:\n  0: it eq\n  2: beq 0x8\n");
        let patterns =
            Patterns::new(&[r"^b(?:eq|ne)$"], &[r"^it[te]{0,3}$"], &[], &[], &[]).unwrap();
        let found = scan_block(&blocks[0], &patterns, true);
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].mnemonic, "beq");
    }
    #[test]
    fn relocation_drives_reachability() {
        let blocks = split_blocks(
            "<ct_fix__x>:\n  0: bl 0x0\n  0: R_ARM_THM_CALL helper\n<helper>:\n  0: bx lr\n",
        );
        let calls = [Regex::new(r"^bl$").unwrap()];
        let reached = compute_reachable_symbols(&blocks, &calls);
        assert!(reached.contains("helper"));
    }

    fn object(name: &str, locals: &[&str], body: &str) -> String {
        let mut text = format!("lib.a({name}):\tfile format elf32-littleriscv\n\nSYMBOL TABLE:\n");
        for local in locals {
            text += &format!("00000000 l     F .text.{local}\t00000002 {local}\n");
        }
        text + "\n" + body
    }

    fn reached_from(listing: &str) -> Vec<bool> {
        let (blocks, origins) = split_blocks_by_object(listing);
        let calls = [Regex::new(r"^jal$").unwrap()];
        reachable_blocks(&blocks, &origins, &calls, is_positive_fixture)
    }

    const CALL_OUTLINED: &str = "<ct_fix__x>:\n  0: jal 0x0\n  0: R_RISCV_CALL_PLT OUTLINED_FUNCTION_2\n";

    #[test]
    fn symbol_table_marks_local_blocks_per_object() {
        let listing = concat!(
            "lib.a(a.o):\tfile format elf32-littleriscv\n\n",
            "SYMBOL TABLE:\n",
            "00000000 l    df *ABS*\t00000000 a.0\n",
            "00000000 l       .text.f\t00000000 $x\n",
            "00000000 l     F .text.OUTLINED_FUNCTION_2\t00000002 OUTLINED_FUNCTION_2\n",
            "00000000 g     F .text.f\t00000004 .hidden f\n",
            "00000000         *UND*\t00000000 g\n\n",
            "Disassembly of section .text.f:\n\n",
            "00000000 <f>:\n       0:      \tret\n\n",
            "Disassembly of section .text.OUTLINED_FUNCTION_2:\n\n",
            "00000000 <OUTLINED_FUNCTION_2>:\n       0:      \tret\n",
        );
        let (blocks, origins) = split_blocks_by_object(listing);
        let symbols: Vec<_> = blocks.iter().map(|b| b.symbol.as_str()).collect();
        assert_eq!(symbols, ["f", "OUTLINED_FUNCTION_2"]);
        assert_eq!(
            origins,
            [
                BlockOrigin { object: 1, local: false },
                BlockOrigin { object: 1, local: true },
            ]
        );
    }

    #[test]
    fn a_label_with_a_trailing_space_does_not_end_the_symbol_table() {
        let listing = concat!(
            "lib.a(a.o):\tfile format elf32-littleriscv\n\n",
            "SYMBOL TABLE:\n",
            "00000000 l       .text.f\t00000000 .L0 \n",
            "00000000 l     F .text.OUTLINED_FUNCTION_2\t00000002 OUTLINED_FUNCTION_2\n\n",
            "Disassembly of section .text.OUTLINED_FUNCTION_2:\n\n",
            "00000000 <OUTLINED_FUNCTION_2>:\n       0:      \tret\n",
        );
        let (_, origins) = split_blocks_by_object(listing);
        assert_eq!(origins, [BlockOrigin { object: 1, local: true }]);
    }

    #[test]
    fn a_local_call_binds_to_the_callers_own_copy() {
        let listing = object(
            "a.o",
            &["OUTLINED_FUNCTION_2"],
            "<OUTLINED_FUNCTION_2>:\n  0: jal 0x0\n  0: R_RISCV_CALL_PLT branchy\n<branchy>:\n  0: beqz a0, 0x8\n",
        ) + &object(
            "b.o",
            &["OUTLINED_FUNCTION_2"],
            &(CALL_OUTLINED.to_string() + "<OUTLINED_FUNCTION_2>:\n  0: ret\n"),
        );
        assert_eq!(reached_from(&listing), [false, false, true, true]);
    }

    #[test]
    fn a_call_another_object_resolves_follows_every_global_copy() {
        let listing = object("a.o", &[], CALL_OUTLINED)
            + &object("b.o", &[], "<OUTLINED_FUNCTION_2>:\n  0: ret\n")
            + &object("c.o", &[], "<OUTLINED_FUNCTION_2>:\n  0: ret\n");
        assert_eq!(reached_from(&listing), [true, true, true]);
    }

    #[test]
    fn another_objects_local_copy_is_not_a_call_target() {
        let listing = object("a.o", &[], CALL_OUTLINED)
            + &object("b.o", &["OUTLINED_FUNCTION_2"], "<OUTLINED_FUNCTION_2>:\n  0: ret\n")
            + &object("c.o", &[], "<OUTLINED_FUNCTION_2>:\n  0: ret\n");
        assert_eq!(reached_from(&listing), [true, false, true]);
    }

    #[test]
    fn reachable_symbols_without_object_boundaries_follow_every_copy() {
        let blocks = split_blocks(concat!(
            "<ct_fix__x>:\n  0: jal 0x0\n  0: R_RISCV_CALL_PLT dup\n",
            "<dup>:\n  0: jal 0x0\n  0: R_RISCV_CALL_PLT first\n",
            "<dup>:\n  0: jal 0x0\n  0: R_RISCV_CALL_PLT second\n",
            "<first>:\n  0: ret\n",
            "<second>:\n  0: ret\n",
        ));
        let calls = [Regex::new(r"^jal$").unwrap()];
        let reached = compute_reachable_symbols(&blocks, &calls);
        assert!(reached.contains("first") && reached.contains("second"));
    }

    #[test]
    fn avr_section_relocation_drives_reachability() {
        let blocks = split_blocks(
            "<ct_fix__x>:\n  0: call 0x0\n  0: R_AVR_CALL .text.helper\n<helper>:\n  0: ret\n",
        );
        let calls = [Regex::new(r"^call$").unwrap()];
        let reached = compute_reachable_symbols(&blocks, &calls);
        assert!(reached.contains("helper"));
    }

    #[test]
    fn parses_nested_generic_symbols_and_architecture_neutral_implicit_offsets() {
        let blocks = split_blocks(
            "<ct_fix__generic::<core::option::Option<u8>>>:\n  nop\n  ret\n",
        );
        assert_eq!(
            blocks[0].symbol,
            "ct_fix__generic::<core::option::Option<u8>>"
        );
        assert_eq!(blocks[0].insns[0].offset, 0);
        assert_eq!(blocks[0].insns[1].offset, 1);
        assert_eq!(
            extract_target("bl <helper::<core::option::Option<u8>>>").as_deref(),
            Some("helper::<core::option::Option<u8>>")
        );
    }

    #[test]
    fn policy_regex_errors_are_structured() {
        assert!(Patterns::new(&["("], &[], &[], &[], &[]).is_err());
        assert!(Patterns::new(&[], &[], &[], &["("], &[]).is_err());
    }

    #[test]
    fn ladder_report_requires_positive_and_every_negative_control() {
        let report = LadderReport {
            target: "thumb".to_string(),
            ladder_symbols_matched: 0,
            ladder_symbols_expected: 0,
            ladder_branches_seen: 0,
            ladder_branches_allowed: 0,
            counted_loop_branches: 0,
            positive_fixtures_checked: 0,
            negative_controls_checked: 1,
            negative_controls_tripped: 1,
            negative_controls_failed_to_trip: Vec::new(),
            ladder_violations: Vec::new(),
        };
        assert_ne!(report.exit_code(), 0);

        let report = LadderReport {
            positive_fixtures_checked: 1,
            negative_controls_checked: 2,
            negative_controls_failed_to_trip: Vec::from([
                "nct_fix__neg__missed".to_string(),
            ]),
            ..report
        };
        assert_ne!(report.exit_code(), 0);
    }

    const TEST_CALIBRATIONS: &[SymbolCalibration] = &[
        SymbolCalibration {
            display_name: "first ladder",
            selector: "first_ladder",
            expected_branches: 1,
        },
        SymbolCalibration {
            display_name: "second ladder",
            selector: "second_ladder",
            expected_branches: 2,
        },
    ];

    fn calibrated_test_target() -> CalibratedSymbolsTarget {
        CalibratedSymbolsTarget {
            triple: "thumbv7em-none-eabi",
            priority: 1,
            toolchain: "stable",
            forbidden: crate::host::isa::THUMB_FORBIDDEN,
            allowed_cmov: crate::host::isa::THUMB_ALLOWED,
            calibrations: TEST_CALIBRATIONS,
            extra_cargo_args: &[],
        }
    }

    #[test]
    fn calibrated_symbols_preserve_independent_exact_counts() {
        let blocks = split_blocks(
            "<first_ladder>:\n  0: beq 0x8\n  2: b 0xa\n\
             <second_ladder>:\n  0: bne 0x8\n  2: cbz r0, 0xa\n",
        );
        let checks = calibrate_blocks(&blocks, &calibrated_test_target()).unwrap();
        assert_eq!(checks.len(), 2);
        assert!(checks.iter().all(SymbolCalibrationResult::passes));
        assert_eq!(checks[0].branches_seen, 1);
        assert_eq!(checks[1].branches_seen, 2);
    }

    #[test]
    fn calibrated_symbols_fail_closed_on_missing_or_duplicate_symbols() {
        let missing = split_blocks("<first_ladder>:\n  0: beq 0x8\n");
        let checks = calibrate_blocks(&missing, &calibrated_test_target()).unwrap();
        assert_eq!(checks[1].symbols_matched, 0);
        assert_ne!(
            CalibratedSymbolsReport {
                target: "thumbv7em-none-eabi".into(),
                checks,
            }
            .exit_code(),
            0
        );

        let duplicate = split_blocks(
            "<first_ladder>:\n  0: beq 0x8\n\
             <other_first_ladder>:\n  0: beq 0x8\n\
             <second_ladder>:\n  0: bne 0x8\n  2: cbz r0, 0xa\n",
        );
        let checks = calibrate_blocks(&duplicate, &calibrated_test_target()).unwrap();
        assert_eq!(checks[0].symbols_matched, 2);
        assert_ne!(
            CalibratedSymbolsReport {
                target: "thumbv7em-none-eabi".into(),
                checks,
            }
            .exit_code(),
            0
        );
    }

    #[test]
    fn calibrated_symbols_reject_bad_client_regex() {
        let mut target = calibrated_test_target();
        target.calibrations = &[SymbolCalibration {
            display_name: "bad",
            selector: "(",
            expected_branches: 0,
        }];
        assert!(calibrate_blocks(&[], &target).is_err());
    }
}
