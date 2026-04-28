package collector

import (
	"context"
	"fmt"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/config"
	"github.com/aws/aws-sdk-go-v2/credentials"
	"github.com/aws/aws-sdk-go-v2/service/ec2"
	ec2Types "github.com/aws/aws-sdk-go-v2/service/ec2/types"
	"github.com/aws/aws-sdk-go-v2/service/ecs"
	ecsTypes "github.com/aws/aws-sdk-go-v2/service/ecs/types"
	"github.com/aws/aws-sdk-go-v2/service/sts"
	"github.com/rs/zerolog/log"
	"golang.org/x/sync/errgroup"
)

type RawECSContainer struct {
	ServiceName       string
	ServiceStatus     string
	TaskDefinitionARN string
	ContainerName     string
	Image             string
	EnvVars           []ecsTypes.KeyValuePair
	Privileged        *bool
	User              *string
	TaskRoleARN       string
	ExecutionRoleARN  string
	NetworkMode       string
	AssignPublicIP    string
	SecurityGroups    []string
	LoadBalancerPort  int32
	Tags              []ecsTypes.Tag
	Region            string
	ClusterARN        string
}

type AWSCollector struct {
	accessKey string
	secretKey string
	region    string
	accountID string
}

func NewAWSCollector(accessKey, secretKey, region string) (*AWSCollector, error) {
	cfg, err := config.LoadDefaultConfig(context.Background(),
		config.WithRegion(region),
		config.WithCredentialsProvider(credentials.NewStaticCredentialsProvider(accessKey, secretKey, "")),
	)
	if err != nil {
		return nil, fmt.Errorf("invalid AWS credentials: %w", err)
	}

	stsClient := sts.NewFromConfig(cfg)
	identity, err := stsClient.GetCallerIdentity(context.Background(), &sts.GetCallerIdentityInput{})
	if err != nil {
		return nil, fmt.Errorf("invalid AWS credentials: %w", err)
	}

	return &AWSCollector{
		accessKey: accessKey,
		secretKey: secretKey,
		region:    region,
		accountID: *identity.Account,
	}, nil
}

func (c *AWSCollector) AccountID() string {
	return c.accountID
}

func (c *AWSCollector) CollectAll(ctx context.Context) ([]RawECSContainer, error) {
	cfg, err := config.LoadDefaultConfig(ctx,
		config.WithRegion(c.region),
		config.WithCredentialsProvider(credentials.NewStaticCredentialsProvider(c.accessKey, c.secretKey, "")),
	)
	if err != nil {
		return nil, err
	}

	ec2Client := ec2.NewFromConfig(cfg)
	regionsOutput, err := ec2Client.DescribeRegions(ctx, &ec2.DescribeRegionsInput{
		Filters: []ec2Types.Filter{
			{
				Name:   aws.String("opt-in-status"),
				Values: []string{"opt-in-not-required", "opted-in"},
			},
		},
	})
	if err != nil {
		return nil, fmt.Errorf("failed to describe regions: %w", err)
	}

	var allContainers []RawECSContainer
	g, gCtx := errgroup.WithContext(ctx)
	sem := make(chan struct{}, 5)
	
	results := make(chan []RawECSContainer, len(regionsOutput.Regions))

	for _, region := range regionsOutput.Regions {
		regName := *region.RegionName
		g.Go(func() error {
			sem <- struct{}{}
			defer func() { <-sem }()
			
			containers, err := c.collectRegion(gCtx, regName)
			if err != nil {
				log.Warn().Err(err).Str("region", regName).Msg("failed to collect region")
				return nil
			}
			results <- containers
			return nil
		})
	}

	if err := g.Wait(); err != nil {
		return nil, err
	}
	close(results)

	for res := range results {
		allContainers = append(allContainers, res...)
	}

	log.Info().Int("count", len(allContainers)).Msg("collected containers from AWS ECS")

	return allContainers, nil
}

func (c *AWSCollector) collectRegion(ctx context.Context, region string) ([]RawECSContainer, error) {
	cfg, err := config.LoadDefaultConfig(ctx,
		config.WithRegion(region),
		config.WithCredentialsProvider(credentials.NewStaticCredentialsProvider(c.accessKey, c.secretKey, "")),
	)
	if err != nil {
		return nil, err
	}

	ecsClient := ecs.NewFromConfig(cfg)
	var containers []RawECSContainer

	listClustersInput := &ecs.ListClustersInput{}
	for {
		output, err := ecsClient.ListClusters(ctx, listClustersInput)
		if err != nil {
			return nil, fmt.Errorf("ListClusters failed: %w", err)
		}

		for _, clusterARN := range output.ClusterArns {
			clusterContainers, err := c.collectCluster(ctx, ecsClient, clusterARN, region)
			if err != nil {
				log.Warn().Err(err).Str("cluster", clusterARN).Str("region", region).Msg("failed to collect cluster")
				continue
			}
			containers = append(containers, clusterContainers...)
		}

		if output.NextToken == nil {
			break
		}
		listClustersInput.NextToken = output.NextToken
	}

	return containers, nil
}

func (c *AWSCollector) collectCluster(ctx context.Context, ecsClient *ecs.Client, clusterARN, region string) ([]RawECSContainer, error) {
	var serviceARNs []string
	listServicesInput := &ecs.ListServicesInput{Cluster: &clusterARN}
	
	for {
		out, err := ecsClient.ListServices(ctx, listServicesInput)
		if err != nil {
			return nil, fmt.Errorf("ListServices failed: %w", err)
		}
		serviceARNs = append(serviceARNs, out.ServiceArns...)
		if out.NextToken == nil {
			break
		}
		listServicesInput.NextToken = out.NextToken
	}

	if len(serviceARNs) == 0 {
		return nil, nil
	}

	var containers []RawECSContainer

	for i := 0; i < len(serviceARNs); i += 10 {
		end := i + 10
		if end > len(serviceARNs) {
			end = len(serviceARNs)
		}
		batch := serviceARNs[i:end]

		descOut, err := ecsClient.DescribeServices(ctx, &ecs.DescribeServicesInput{
			Cluster:  &clusterARN,
			Services: batch,
		})
		if err != nil {
			log.Warn().Err(err).Strs("batch", batch).Msg("DescribeServices failed")
			continue
		}

		for _, svc := range descOut.Services {
			if svc.TaskDefinition == nil {
				continue
			}
			taskDefOut, err := ecsClient.DescribeTaskDefinition(ctx, &ecs.DescribeTaskDefinitionInput{
				TaskDefinition: svc.TaskDefinition,
			})
			if err != nil || taskDefOut.TaskDefinition == nil {
				log.Warn().Err(err).Str("taskDef", strVal(svc.TaskDefinition)).Msg("DescribeTaskDefinition failed")
				continue
			}
			taskDef := taskDefOut.TaskDefinition

			assignPublicIP := "DISABLED"
			var sgs []string
			if svc.NetworkConfiguration != nil && svc.NetworkConfiguration.AwsvpcConfiguration != nil {
				assignPublicIP = string(svc.NetworkConfiguration.AwsvpcConfiguration.AssignPublicIp)
				sgs = svc.NetworkConfiguration.AwsvpcConfiguration.SecurityGroups
			}

			for _, containerDef := range taskDef.ContainerDefinitions {
				raw := RawECSContainer{
					ServiceName:       strVal(svc.ServiceName),
					ServiceStatus:     strVal(svc.Status),
					TaskDefinitionARN: strVal(svc.TaskDefinition),
					ContainerName:     strVal(containerDef.Name),
					Image:             strVal(containerDef.Image),
					EnvVars:           containerDef.Environment,
					Privileged:        containerDef.Privileged,
					User:              containerDef.User,
					TaskRoleARN:       strVal(taskDef.TaskRoleArn),
					ExecutionRoleARN:  strVal(taskDef.ExecutionRoleArn),
					NetworkMode:       string(taskDef.NetworkMode),
					AssignPublicIP:    assignPublicIP,
					SecurityGroups:    sgs,
					Region:            region,
					ClusterARN:        clusterARN,
				}

				if len(svc.LoadBalancers) > 0 && svc.LoadBalancers[0].ContainerPort != nil {
					raw.LoadBalancerPort = *svc.LoadBalancers[0].ContainerPort
				}
				raw.Tags = svc.Tags

				containers = append(containers, raw)
			}
		}
	}

	return containers, nil
}

func strVal(s *string) string {
	if s == nil {
		return ""
	}
	return *s
}
