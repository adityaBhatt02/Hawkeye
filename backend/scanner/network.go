package scanner

import (
	"context"
	"fmt"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/config"
	"github.com/aws/aws-sdk-go-v2/credentials"
	"github.com/aws/aws-sdk-go-v2/service/ec2"
	ec2Types "github.com/aws/aws-sdk-go-v2/service/ec2/types"
	"github.com/google/uuid"
	"github.com/rs/zerolog/log"
	"hawkeye/normalizer"
)

func ScanNetwork(ctx context.Context, asset normalizer.UnifiedAsset, accessKey, secretKey, region string) ([]normalizer.Finding, error) {
	var findings []normalizer.Finding

	cfg, err := config.LoadDefaultConfig(ctx,
		config.WithRegion(region),
		config.WithCredentialsProvider(credentials.NewStaticCredentialsProvider(accessKey, secretKey, "")),
	)
	if err != nil {
		return nil, err
	}

	ec2Client := ec2.NewFromConfig(cfg)

	var sgs []ec2Types.SecurityGroup

	demoOut, err := ec2Client.DescribeSecurityGroups(ctx, &ec2.DescribeSecurityGroupsInput{
		Filters: []ec2Types.Filter{
			{Name: aws.String("group-name"), Values: []string{"hawkeye-demo-sg"}},
		},
	})
	if err == nil {
		sgs = append(sgs, demoOut.SecurityGroups...)
	}

	if len(sgs) == 0 && asset.VpcID != "" {
		vpcOut, err := ec2Client.DescribeSecurityGroups(ctx, &ec2.DescribeSecurityGroupsInput{
			Filters: []ec2Types.Filter{
				{Name: aws.String("vpc-id"), Values: []string{asset.VpcID}},
			},
		})
		if err == nil {
			sgs = append(sgs, vpcOut.SecurityGroups...)
		}
	}

	if len(sgs) == 0 {
		log.Warn().Str("asset_id", asset.ID).Msg("no security groups found for asset")
	}

	for _, sg := range sgs {
		for _, perm := range sg.IpPermissions {
			isOpenToInternet := false
			for _, ipRange := range perm.IpRanges {
				if ipRange.CidrIp != nil && *ipRange.CidrIp == "0.0.0.0/0" {
					isOpenToInternet = true
					break
				}
			}
			for _, ipv6Range := range perm.Ipv6Ranges {
				if ipv6Range.CidrIpv6 != nil && *ipv6Range.CidrIpv6 == "::/0" {
					isOpenToInternet = true
					break
				}
			}

			if isOpenToInternet && perm.FromPort != nil {
				port := *perm.FromPort
				
				var severity normalizer.Severity
				var title, fix string

				if port == 22 {
					severity = normalizer.SeverityCritical
					title = "SSH (port 22) open to entire internet"
					fix = "Restrict to specific IP ranges or use SSM Session Manager"
				} else if port == 3306 || port == 5432 || port == 27017 {
					severity = normalizer.SeverityCritical
					title = "Database port open to entire internet"
					fix = "Databases must never be directly internet-accessible"
				} else if port == 80 || port == 443 {
					severity = normalizer.SeverityMedium
					title = "Web port open to entire internet"
					fix = "Consider using a WAF or CloudFront in front"
				} else {
					severity = normalizer.SeverityHigh
					title = fmt.Sprintf("Port %d open to entire internet", port)
					fix = "Review if this port needs to be publicly accessible"
				}

				findings = append(findings, normalizer.Finding{
					ID:          uuid.New().String(),
					AssetID:     asset.ID,
					Type:        normalizer.FindingTypeMisconfiguration,
					Severity:    severity,
					Title:       title,
					Description: fmt.Sprintf("Security Group %s has an inbound rule allowing traffic from 0.0.0.0/0 on port %d", *sg.GroupName, port),
					Fix:         fix,
					CreatedAt:   time.Now().UTC(),
				})
			}
		}
	}

	if asset.IsPublic {
		findings = append(findings, normalizer.Finding{
			ID:          uuid.New().String(),
			AssetID:     asset.ID,
			Type:        normalizer.FindingTypeMisconfiguration,
			Severity:    normalizer.SeverityHigh,
			Title:       "Container has public IP assigned",
			Description: "The container is directly accessible from the public internet.",
			Fix:         "Use a load balancer instead of direct public IP",
			CreatedAt:   time.Now().UTC(),
		})
	}

	return findings, nil
}
