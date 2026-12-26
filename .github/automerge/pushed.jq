# When this head became the PR's head, "" if unknown. A commit can have older runs on another branch,
# and a force push can bring an old one back, so take the later of the two.
def latest: if length == 0 then "" else max end;
[ $runs[0].workflow_runs[]
  | select(.head_branch == $branch and .head_repository.full_name == $repo) | .created_at ]
| if length == 0 then ""
  else [min, ($events[0][] | select(.event == "head_ref_force_pushed" or .event == "head_ref_restored") | .created_at)] | latest
  end
