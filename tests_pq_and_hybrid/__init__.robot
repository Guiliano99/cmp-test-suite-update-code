# SPDX-FileCopyrightText: Copyright 2026 Siemens AG
# SPDX-License-Identifier: Apache-2.0

*** Settings ***
Documentation       Initialize the CMP profile for all test files in this directory.
Resource            ../resources/profile.resource
Suite Setup         Configure Suite CMP Profile
# A BuiltIn keyword: child suites do not see the keywords imported here.
Test Setup          Skip If    $PROFILE.excluded_test_tags($TEST_TAGS)
...                 The ${PROFILE.name} CMP profile excludes a feature this test uses (excluded_tags: ${PROFILE.excluded_tags}).
