<!--
    Licensed to the Apache Software Foundation (ASF) under one or more
    contributor license agreements.  See the NOTICE file distributed with
    this work for additional information regarding copyright ownership.
    The ASF licenses this file to You under the Apache License, Version 2.0
    (the "License"); you may not use this file except in compliance with
    the License.  You may obtain a copy of the License at

    http://www.apache.org/licenses/LICENSE-2.0
    
    Unless required by applicable law or agreed to in writing, software
    distributed under the License is distributed on an "AS IS" BASIS,
    WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
    See the License for the specific language governing permissions and
    limitations under the License.
-->

# Contributing to seata-go

We warmly welcome your interest in contributing to seata-go and encourage you to get involved. The following contribution guidelines will help you get started.

[[Primary contribution guide](./CONTRIBUTING.md)]

## Topics

* [Reporting general issues](#reporting-general-issues)
* [Code and documentation contributions](#code-and-documentation-contributions)
* [Test case contributions](#test-case-contributions)
* [Other ways to help](#other-ways-to-help)
* [Code style](#code-style)

## Reporting general issues

We consider every seata-go user a valued contributor. After using seata-go, you may have feedback about the project. Feel free to share it through [NEW ISSUE](https://github.com/apache/incubator-seata-go/issues/new/choose).

Because seata-go is developed by a distributed team, we appreciate clear, detailed, and accurate issue reports. To communicate efficiently, search for existing reports before opening an issue. If one already covers your problem, add your details in its comments instead of creating a duplicate.

To standardize issue details, we provide [issue templates](./.github/ISSUE_TEMPLATE). Follow their instructions and complete the requested fields.

You can open an issue for many reasons:

* Bug reports
* Feature requests
* Performance problems
* Feature proposals
* Feature designs
* Requests for help
* Incomplete documentation
* Test improvements
* Any questions about the project
* And more

When opening an issue, remove sensitive data from your post, such as passwords, keys, network locations, or private business data.

## Code and documentation contributions

We encourage any action that improves seata-go. On GitHub, improvements are submitted through PRs (pull requests).

* If you find a typo, try fixing it!
* If you find a bug, try fixing it!
* If you find redundant code, try removing it!
* If you find missing test cases, try adding them!
* If you can improve a feature, **do not** hesitate!
* If you find code difficult to understand, try adding comments to make it clearer!
* If you find poorly structured code, try refactoring it!
* Help improving the documentation is always welcome!
* If you find incorrect documentation, go ahead and fix it!
* ...

It is impossible to list every way to contribute. Keep this principle in mind:

> We welcome all your PRs.

When you are ready to improve seata-go through a PR, review the following rules.

* [Workspace preparation](#workspace-preparation)
* [Branch definitions](#branch-definitions)
* [Commit rules](#commit-rules)
* [PR description](#pr-description)

### Workspace preparation

To submit a PR, you need a GitHub account. Then prepare your workspace as follows:

1. **FORK** seata-go into your account by clicking Fork on the [apache/seata-go](https://github.com/apache/incubator-seata-go) project page. Your fork will be available at `https://github.com/<your-username>/seata-go`, where your-username is your GitHub username.

2. **Clone** your fork for local development with `git clone git@github.com:<your-username>/seata-go.git`. Then create a new branch for your changes.

3. **Configure the remote** by setting upstream to `git@github.com:apache/seata-go.git` with these commands:

```bash
git remote add upstream git@github.com:apache/seata-go.git
git remote set-url --push upstream no-pushing
```

Check your Git remote configuration with:

```shell
$ git remote -v
origin     git@github.com:<your-username>/seata-go.git (fetch)
origin     git@github.com:<your-username>/seata-go.git (push)
upstream   git@github.com:apache/seata-go.git (fetch)
upstream   no-pushing (push)
```

This remote makes it easy to synchronize your local branch with upstream.

### Branch definitions

Contributions through pull requests currently target seata-go's [development branch](https://github.com/apache/incubator-seata-go/tree/master). Review the branch definitions before contributing.

Remember that pull requests target the development branch. The seata-go project also has release branches (such as 0.6.0 and 0.6.1), feature branches, hotfix branches, and the master branch.

An official release has a release branch named after its version.

After release, commits from the release branch are merged into the master branch.

When a bug is found in a release, we decide whether to fix it in a future release or a dedicated hotfix. For a hotfix, we create a branch from the corresponding release branch, fix and verify the code, and merge it into develop and master.

Larger features use dedicated feature branches for development and verification.


### Commit rules

In seata-go, we pay particular attention to two commit rules:

* [Commit messages](#commit-messages)
* [Commit content](#commit-content)

#### Commit messages

Commit messages help reviewers understand a PR's purpose and make code review faster. Use clear, specific messages rather than vague ones. We recommend these commit message types:

* docs: xxxx. For example, "docs: add docs about seata-go cluster installation".
* feature: xxxx.For example, "feature: support oracle in AT mode".
* bugfix: xxxx. For example, "bugfix: fix panic when input nil parameter".
* optimize: xxxx. For example, "optimize: simplify to make codes more readable".
* test: xxx. For example, "test: add unit test case for func InsertIntoArray".
* Other clear and explicit descriptions.

We discourage vague commit messages such as:

* ~~Fix bugs~~
* ~~Update~~
* ~~Add documentation~~

If you are unsure where to start, read [How to Write a Git Commit Message](http://chris.beams.io/posts/git-commit/).

#### Commit content

Commit content consists of all changes in one commit. Each commit should be complete enough to review without relying on other commits and should pass CI to avoid leaving the code in an inconsistent state. Keep these three rules in mind:

* Avoid excessively large commits.
* Make each commit complete and reviewable.
* Check Git configuration (`user.name`, `user.email`) before committing to ensure it is associated with your GitHub account.

```bash
git config --get user.name
git config --get user.email
```

* When submitting a PR, add a brief description of your changes to dev.md in the 'changes/' directory.


For code changes, we also recommend reading seata-go's [code style](#code-style).

Both commit messages and commit content are important to code review.

#### Formatting code

Before submitting code, run the formatting script from the project root:

~~~shell
sh goimports.sh
~~~


### PR description

PRs are the only way to change files in the seata-go project. Provide a detailed PR description so reviewers can understand your intent; there is no such thing as too much relevant detail. Follow the [PR template](./.github/PULL_REQUEST_TEMPLATE.md) when submitting a pull request.

## Test case contributions

All test contributions are welcome. Functional test cases are currently a high priority for seata-go.

* For unit tests, create an xxx_test.go file in the relevant directory.

## Other ways to help

GitHub is the main collaboration space for seata-go, so its latest updates are available here. PRs are one clear way to help, but many other contributions are welcome.

* Reply to other people's issues when you can.
* Help solve other users' problems.
* Help review other contributors' PR designs.
* Help review code in other contributors' PRs.
* Discuss seata-go to clarify ideas.
* Share seata-go technology beyond GitHub.
* Write blog posts about seata-go, and more.


## Code style

Seata-go's code style follows [uber-go/guide](https://github.com/uber-go/guide).


### IDE plugin installation (optional)

*Installation is optional, but these tools can help identify problems while coding.*

Install the go fmt and goimports plugins; see https://github.com/golang/tools for details.
