# ===========================================================================
# Garde-fous de cout
#
# Avec 4 instances allumees, le lab coute environ 0,20 $/h. Oublie-les
# allumees un week-end et tu perds ~10 $ ; une semaine et les 50 $ y passent.
# L'arret automatique quotidien est la ressource la plus utile de tout ce
# module.
# ===========================================================================

locals {
  lab_instance_ids = [
    aws_instance.dc01.id,
    aws_instance.ws01.id,
    aws_instance.ws02.id,
    aws_instance.kali01.id,
  ]
}

# ---------------------------------------------------------------------------
# Arret automatique quotidien via EventBridge Scheduler.
# Cible universelle aws-sdk:ec2:stopInstances : pas de Lambda a maintenir.
# ---------------------------------------------------------------------------

data "aws_iam_policy_document" "scheduler_assume" {
  count = var.enable_auto_stop ? 1 : 0

  statement {
    actions = ["sts:AssumeRole"]
    principals {
      type        = "Service"
      identifiers = ["scheduler.amazonaws.com"]
    }
  }
}

resource "aws_iam_role" "scheduler" {
  count = var.enable_auto_stop ? 1 : 0

  name               = "pfa-lab-scheduler"
  assume_role_policy = data.aws_iam_policy_document.scheduler_assume[0].json
}

data "aws_iam_policy_document" "scheduler_stop" {
  count = var.enable_auto_stop ? 1 : 0

  statement {
    actions   = ["ec2:StopInstances"]
    resources = ["*"]
  }

  statement {
    actions   = ["ec2:DescribeInstances", "ec2:DescribeInstanceStatus"]
    resources = ["*"]
  }
}

resource "aws_iam_role_policy" "scheduler_stop" {
  count = var.enable_auto_stop ? 1 : 0

  name   = "pfa-lab-scheduler-stop"
  role   = aws_iam_role.scheduler[0].id
  policy = data.aws_iam_policy_document.scheduler_stop[0].json
}

resource "aws_scheduler_schedule" "auto_stop" {
  count = var.enable_auto_stop ? 1 : 0

  name        = "pfa-lab-auto-stop"
  description = "Arret quotidien de toutes les instances du lab AD"
  group_name  = "default"

  flexible_time_window {
    mode = "OFF"
  }

  schedule_expression          = var.auto_stop_cron
  schedule_expression_timezone = var.auto_stop_timezone

  target {
    arn      = "arn:aws:scheduler:::aws-sdk:ec2:stopInstances"
    role_arn = aws_iam_role.scheduler[0].arn

    input = jsonencode({
      InstanceIds = local.lab_instance_ids
    })

    retry_policy {
      maximum_retry_attempts = 3
    }
  }
}

# ---------------------------------------------------------------------------
# Alerte budgetaire.
#
# AWS Budgets exige des droits de facturation. Les comptes etudiants et les
# sandbox AWS Academy ne les accordent pas toujours : si terraform apply
# echoue ici avec AccessDenied, passe enable_budget a false. Tu perds
# l'alerte, pas le lab.
# ---------------------------------------------------------------------------

resource "aws_budgets_budget" "lab" {
  count = var.enable_budget && var.budget_alert_email != "" ? 1 : 0

  name         = "pfa-lab-budget"
  budget_type  = "COST"
  limit_amount = var.budget_limit_usd
  limit_unit   = "USD"
  time_unit    = "MONTHLY"

  # 50 % du budget consomme : simple information.
  notification {
    comparison_operator        = "GREATER_THAN"
    threshold                  = 50
    threshold_type             = "PERCENTAGE"
    notification_type          = "ACTUAL"
    subscriber_email_addresses = [var.budget_alert_email]
  }

  # 80 % : il est temps d'arreter les instances non indispensables.
  notification {
    comparison_operator        = "GREATER_THAN"
    threshold                  = 80
    threshold_type             = "PERCENTAGE"
    notification_type          = "ACTUAL"
    subscriber_email_addresses = [var.budget_alert_email]
  }

  # Projection a 100 % : previent AVANT que le depassement arrive.
  notification {
    comparison_operator        = "GREATER_THAN"
    threshold                  = 100
    threshold_type             = "PERCENTAGE"
    notification_type          = "FORECASTED"
    subscriber_email_addresses = [var.budget_alert_email]
  }
}
