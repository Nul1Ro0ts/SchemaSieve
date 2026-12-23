# SchemaSieve
SchemaSieve is a read-only authorization scanner for GitLab's GraphQL API. You point it at a GitLab instance and a fixture group/project you control, give it tokens for seven roles, and it checks whether any GraphQL root field returns data to a role that shouldn't have it.
