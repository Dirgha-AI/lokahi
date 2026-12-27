// Board roles: chairs and members may read meters and acknowledge alerts in
// the EU region at level 2 or above; valve cutoff is always forbidden.
permit(
  principal in [User::"alice", User::"bob"],
  action in [Action::"read_meter", Action::"acknowledge_alert"],
  resource
)
when { context.region == "eu" && context.level >= 2 };

forbid(
  principal,
  action == Action::"cutoff_water_valve",
  resource
);
